<?php

declare(strict_types=1);

namespace Modules\Zones\Actions;

use Illuminate\Support\Facades\DB;
use Illuminate\Validation\ValidationException;
use Modules\Filtering\Support\IpNetwork;
use Modules\Zones\Enums\ZoneType;
use Modules\Zones\Models\TsigKey;
use Modules\Zones\Models\Zone;
use Modules\Zones\Validators\DestinationValidator;

/**
 * Transfer settings (docs/12 §4) and a new revision. Native zones: `transfer_allow` (CIDRs; a bare IP becomes /32 or
 * /128), `also_notify` (IP[:port]) and `tsig_key_id` (stored as transfer_tsig_key_id). Slave zones: `tsig_key_id` only
 * (masters go through UpdateZoneDestinationsAction).
 */
final readonly class UpdateZoneTransferAction
{
    private const MAX_ENTRIES = 64;

    public function __construct(private DestinationValidator $destinations, private PublishZoneAction $publish) {}

    /**
     * @param  array{transfer_allow?: mixed, also_notify?: mixed, tsig_key_id?: mixed}  $input
     */
    public function handle(Zone $zone, array $input, ?string $actorId = null): Zone
    {
        $keyId = isset($input['tsig_key_id']) && $input['tsig_key_id'] !== '' ? strtolower((string) $input['tsig_key_id']) : null;
        $errors = [];
        if ($keyId !== null && ! TsigKey::query()->whereKey($keyId)->exists()) {
            $errors['tsig_key_id'] = __('Unknown TSIG key.');
        }

        $attributes = match ($zone->type) {
            ZoneType::Native => [
                'transfer_allow' => $this->cidrs($input['transfer_allow'] ?? [], $errors),
                'also_notify' => $this->notify($input['also_notify'] ?? [], $errors),
                'transfer_tsig_key_id' => $keyId,
            ],
            ZoneType::Slave => ['tsig_key_id' => $keyId],
            default => throw ValidationException::withMessages(['type' => __('This zone type has no transfer settings.')]),
        };

        if ($errors !== []) {
            throw ValidationException::withMessages($errors);
        }

        return DB::transaction(function () use ($zone, $attributes, $actorId): Zone {
            $zone->fill($attributes)->save();
            $this->publish->handle($zone, $actorId);

            return $zone->refresh();
        });
    }

    /**
     * Also used by CreateZoneAction (`master` = native + transfer_allow).
     *
     * @param  array<string, mixed>  $errors
     * @return list<string>
     */
    public function cidrs(mixed $values, array &$errors): array
    {
        $out = [];
        foreach ($this->entries($values) as $i => $value) {
            $cidr = IpNetwork::normalize($value, str_contains($value, ':') ? 6 : 4);
            if ($cidr === null) {
                $errors["transfer_allow.{$i}"] ??= __('Invalid CIDR: :value', ['value' => $value]);
            }
            $out[(string) $cidr] = true;
        }
        if (count($out) > self::MAX_ENTRIES) {
            $errors['transfer_allow'] = __('At most :max entries.', ['max' => (string) self::MAX_ENTRIES]);
        }

        return array_map(strval(...), array_keys($out));
    }

    /**
     * Same IP / IP:port / [IPv6]:port syntax as stub masters.
     *
     * @param  array<string, mixed>  $errors
     * @return list<string>
     */
    private function notify(mixed $values, array &$errors): array
    {
        $entries = array_values(array_unique($this->entries($values)));
        if ($entries === []) {
            return [];
        }

        try {
            return $this->destinations->validate(ZoneType::Stub, $entries, 'also_notify');
        } catch (ValidationException $e) {
            foreach ($e->errors() as $field => $messages) {
                $errors[(string) $field] = $messages[0];
            }

            return [];
        }
    }

    /**
     * @return list<string>
     */
    private function entries(mixed $values): array
    {
        return array_values(array_filter(array_map(fn (mixed $v): string => trim((string) (is_scalar($v) ? $v : '')), is_array($values) ? $values : []), fn (string $v): bool => $v !== ''));
    }
}
