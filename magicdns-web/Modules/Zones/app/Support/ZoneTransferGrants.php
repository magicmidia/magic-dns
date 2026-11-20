<?php

declare(strict_types=1);

namespace Modules\Zones\Support;

use Illuminate\Support\Facades\DB;
use Illuminate\Validation\ValidationException;
use Modules\Core\Support\Secrets;
use Modules\Filtering\Support\IpNetwork;
use Modules\Zones\Actions\CreateTsigKeyAction;
use Modules\Zones\Actions\UpdateZoneTransferAction;
use Modules\Zones\Contracts\ZoneTransferPeers;
use Modules\Zones\Enums\TsigAlgorithm;
use Modules\Zones\Enums\ZoneType;
use Modules\Zones\Models\TsigKey;
use Modules\Zones\Models\View;
use Modules\Zones\Models\Zone;
use SensitiveParameter;

final readonly class ZoneTransferGrants implements ZoneTransferPeers
{
    public function __construct(private UpdateZoneTransferAction $update, private CreateTsigKeyAction $createKey) {}

    public function grant(string $zoneName, string $peer, string $tsigName, string $tsigAlgorithm, #[SensitiveParameter] string $tsigSecret): bool
    {
        $zone = $this->zone($zoneName);
        if ($zone === null || $zone->type !== ZoneType::Native) {
            throw ValidationException::withMessages(['zone' => __('Unknown native zone :zone.', ['zone' => $zoneName])]);
        }
        $cidr = self::cidr($peer) ?? throw ValidationException::withMessages(['peer' => __('Invalid transfer peer :peer.', ['peer' => $peer])]);

        return DB::transaction(function () use ($zone, $peer, $cidr, $tsigName, $tsigAlgorithm, $tsigSecret): bool {
            $key = $this->key($tsigName, $tsigAlgorithm, $tsigSecret);
            if ($zone->transfer_tsig_key_id !== null && $zone->transfer_tsig_key_id !== $key->id) {
                throw ValidationException::withMessages(['tsig_key_id' => __('The zone already uses another TSIG key for transfers.')]);
            }

            $allow = $zone->transfer_allow ?? [];
            $notify = $zone->also_notify ?? [];
            if (in_array($cidr, $allow, true) && in_array($peer, $notify, true) && $zone->transfer_tsig_key_id === $key->id) {
                return false;
            }

            $this->update->handle($zone, [
                'transfer_allow' => array_values(array_unique([...$allow, $cidr])),
                'also_notify' => array_values(array_unique([...$notify, $peer])),
                'tsig_key_id' => $key->id,
            ]);

            return true;
        });
    }

    public function revoke(string $zoneName, string $peer): bool
    {
        $zone = $this->zone($zoneName);
        $cidr = self::cidr($peer);
        if ($zone === null || $zone->type !== ZoneType::Native || $cidr === null) {
            return false;
        }

        $allow = array_values(array_diff($zone->transfer_allow ?? [], [$cidr]));
        $notify = array_values(array_diff($zone->also_notify ?? [], [$peer]));
        if ($allow === ($zone->transfer_allow ?? []) && $notify === ($zone->also_notify ?? [])) {
            return false;
        }

        $this->update->handle($zone, ['transfer_allow' => $allow, 'also_notify' => $notify, 'tsig_key_id' => $zone->transfer_tsig_key_id]);

        return true;
    }

    private function zone(string $name): ?Zone
    {
        $fqdn = DomainName::absolute($name);

        return $fqdn === null ? null : Zone::query()->where('view_id', View::default()->id)->where('name', $fqdn)->first();
    }

    /**
     * The peer's TSIG key in MagicDNS: created with the given secret, or an existing one with the same secret.
     */
    private function key(string $name, string $algorithm, string $secret): TsigKey
    {
        $fqdn = DomainName::absolute($name);
        $algo = TsigAlgorithm::tryFrom(strtolower($algorithm));
        if ($fqdn === null || $algo === null) {
            throw ValidationException::withMessages(['tsig_key_id' => __('Invalid TSIG key name or algorithm.')]);
        }

        $key = TsigKey::query()->where('name', $fqdn)->first();
        if ($key === null) {
            return $this->createKey->handle($fqdn, $algo, $secret)['key'];
        }

        $raw = base64_decode(trim($secret), true);
        if ($key->algorithm !== $algo || $raw === false || ! hash_equals(Secrets::decrypt($key->secret, 'tsig:'.$key->id), $raw)) {
            throw ValidationException::withMessages(['tsig_key_id' => __('A TSIG key named :name already exists with another secret.', ['name' => $fqdn])]);
        }

        return $key;
    }

    /**
     * IP, IP:port or [IPv6]:port → host CIDR.
     */
    private static function cidr(string $peer): ?string
    {
        $ip = match (true) {
            preg_match('/^\[([^\]]+)\](?::\d+)?$/', $peer, $m) === 1 => $m[1],
            substr_count($peer, ':') === 1 => explode(':', $peer)[0],
            default => $peer,
        };

        return filter_var($ip, FILTER_VALIDATE_IP) === false ? null : IpNetwork::normalize($ip, str_contains($ip, ':') ? 6 : 4);
    }
}
