<?php

declare(strict_types=1);

namespace Modules\Zones\Support;

use Illuminate\Support\Str;
use Illuminate\Validation\ValidationException;
use Modules\Core\Contracts\AxfrClient;
use Modules\Core\Support\Secrets;
use Modules\Zones\Contracts\AxfrZoneSource;
use Modules\Zones\Models\TsigKey;
use RuntimeException;

/**
 * A zone read by AXFR as BIND text (docs/16 C34 zone import; C37 RPZ blocklists use AxfrClient the same way), signed
 * with a TSIG key of MagicDNS when given.
 */
final readonly class AxfrSource implements AxfrZoneSource
{
    public function __construct(private AxfrClient $client) {}

    /**
     * @param  string  $server  host, host:port, IPv6 or [IPv6]:port (port 53 by default)
     *
     * @throws ValidationException
     */
    public function fetch(string $server, string $zone, ?string $tsigKey = null): string
    {
        $origin = DomainName::absolute($zone) ?? throw ValidationException::withMessages(['axfr_zone' => __('Invalid zone name.')]);
        [$host, $port] = self::endpoint($server);
        $lines = $this->lines($host, $port, $origin, $tsigKey);

        return '$ORIGIN '.$origin."\n".implode("\n", $lines)."\n";
    }

    /**
     * @return list<string>
     *
     * @throws ValidationException
     */
    public function lines(string $host, int $port, string $zone, ?string $tsigKey): array
    {
        try {
            return $this->client->transfer($host, $port, $zone, self::tsig($tsigKey));
        } catch (RuntimeException $e) {
            throw ValidationException::withMessages(['server' => __('AXFR failed: :error', ['error' => $e->getMessage()])]);
        }
    }

    /**
     * @return array{0: string, 1: int}
     *
     * @throws ValidationException
     */
    public static function endpoint(string $server): array
    {
        $server = trim($server);
        $port = 53;
        if (preg_match('/^\[([0-9a-f:.]+)\](?::(\d{1,5}))?$/i', $server, $m) === 1) {
            [$host, $port] = [$m[1], (int) ($m[2] ?? 53)];
        } elseif (substr_count($server, ':') === 1) {
            [$host, $p] = explode(':', $server);
            $port = (int) $p;
        } else {
            $host = $server;
        }
        $validHost = filter_var($host, FILTER_VALIDATE_IP) !== false || DomainName::absolute($host) !== null;
        if (! $validHost || $port < 1 || $port > 65535) {
            throw ValidationException::withMessages(['server' => __('Use host, host:port or [IPv6]:port.')]);
        }

        return [$host, $port];
    }

    /**
     * @return array{name: string, algorithm: string, secret: string}|null
     *
     * @throws ValidationException
     */
    private static function tsig(?string $key): ?array
    {
        if ($key === null || trim($key) === '') {
            return null;
        }
        $row = TsigKey::query()
            ->when(Str::isUlid($key), fn ($q) => $q->whereKey(strtolower($key)), fn ($q) => $q->where('name', rtrim(strtolower($key), '.').'.'))
            ->first() ?? throw ValidationException::withMessages(['tsig_key' => __('Unknown TSIG key.')]);

        return ['name' => $row->name, 'algorithm' => $row->algorithm->value, 'secret' => Secrets::decrypt($row->secret, 'tsig:'.$row->id)];
    }
}
