<?php

declare(strict_types=1);

namespace Modules\Drivers\Engines\Bind9;

use Modules\Drivers\Support\DriverException;

/**
 * The MagicDNS-managed include (`magicdns-zones.conf`): one `zone "…" { … };` (or MagicDNS-owned `key`) statement per line, so a zone is
 * added, replaced or removed by its line and nothing else in the file (or in named.conf) is touched.
 */
final class ZonesConf
{
    private const string HEADER = '// Managed by MagicDNS (driver bind9): one zone per line. Do not edit by hand.';

    /**
     * @param  array{primaries: string, port: int}|null  $secondary  null = dynamic primary zone
     */
    public static function block(string $zone, string $file, string $tsigName, ?array $secondary = null): string
    {
        $name = self::zoneName($zone);
        $key = '"'.self::safe($tsigName, '/^[A-Za-z0-9._-]+$/').'"';
        $file = '"'.self::safe($file, '#^/[A-Za-z0-9._/-]+$#').'"';

        $body = $secondary === null
            ? "type primary; file {$file}; check-integrity no; allow-update { key {$key}; };"
            : 'type secondary; primaries { '.self::safe($secondary['primaries'], '/^[0-9A-Fa-f:.]+$/')." port {$secondary['port']} key {$key}; }; file {$file};";

        return "zone \"{$name}\" { {$body} allow-transfer { key {$key}; }; };";
    }

    public static function put(string $conf, string $zone, string $block): string
    {
        return self::putLine($conf, self::zonePrefix($zone), $block);
    }

    /**
     * `key` statement of a TSIG key MagicDNS owns (the RPZ transfer key, docs/16 C8): BIND needs it to sign the
     * transfer; operator keys stay in named.conf.
     */
    public static function keyBlock(string $name, string $algorithm, string $secret): string
    {
        $name = self::safe(rtrim($name, '.'), '/^[A-Za-z0-9._-]+$/');
        $algorithm = self::safe($algorithm, '/^hmac-sha(256|384|512)$/');
        if (preg_match('#^[A-Za-z0-9+/=]+$#', $secret) !== 1) {
            // Never echoed: the value is a secret.
            throw new DriverException(__('The TSIG secret must be base64.'), retryable: false);
        }

        return "key \"{$name}\" { algorithm {$algorithm}; secret \"{$secret}\"; };";
    }

    public static function putKey(string $conf, string $name, string $block): string
    {
        // Keys go first, before the zones that use them.
        return self::putLine($conf, 'key "'.self::safe(rtrim($name, '.'), '/^[A-Za-z0-9._-]+$/').'" ', $block, prepend: true);
    }

    private static function putLine(string $conf, string $prefix, string $block, bool $prepend = false): string
    {
        $lines = self::lines($conf);
        $index = self::find($lines, $prefix);
        if ($index === null && $prepend) {
            array_unshift($lines, $block);
        } elseif ($index === null) {
            $lines[] = $block;
        } else {
            $lines[$index] = $block;
        }

        return self::render($lines);
    }

    public static function remove(string $conf, string $zone): string
    {
        $lines = self::lines($conf);
        $index = self::find($lines, self::zonePrefix($zone));
        if ($index === null) {
            return $conf;
        }
        unset($lines[$index]);

        return self::render(array_values($lines));
    }

    public static function has(string $conf, string $zone): bool
    {
        return self::find(self::lines($conf), self::zonePrefix($zone)) !== null;
    }

    /**
     * Zone name as written in named.conf (no trailing dot), restricted to hostname characters (no conf injection).
     */
    public static function zoneName(string $zone): string
    {
        return self::safe(rtrim(strtolower($zone), '.'), '/^[a-z0-9_]([a-z0-9_.-]*[a-z0-9_])?$/');
    }

    private static function zonePrefix(string $zone): string
    {
        return 'zone "'.self::zoneName($zone).'" ';
    }

    /**
     * @param  list<string>  $lines
     */
    private static function find(array $lines, string $prefix): ?int
    {
        $prefix = strtolower($prefix);
        foreach ($lines as $i => $line) {
            if (str_starts_with(strtolower(ltrim($line)), $prefix)) {
                return $i;
            }
        }

        return null;
    }

    /**
     * @return list<string>
     */
    private static function lines(string $conf): array
    {
        return array_values(array_filter(preg_split('/\R/', $conf) ?: [], fn (string $l): bool => trim($l) !== '' && trim($l) !== self::HEADER));
    }

    /**
     * @param  list<string>  $lines
     */
    private static function render(array $lines): string
    {
        return implode("\n", [self::HEADER, ...$lines])."\n";
    }

    private static function safe(string $value, string $pattern): string
    {
        if (preg_match($pattern, $value) !== 1) {
            throw new DriverException(__('Invalid value for the BIND configuration: :value', ['value' => mb_substr($value, 0, 80)]), retryable: false);
        }

        return $value;
    }
}
