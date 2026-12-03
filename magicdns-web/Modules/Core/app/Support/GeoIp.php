<?php

declare(strict_types=1);

namespace Modules\Core\Support;

use MaxMind\Db\Reader;
use Symfony\Component\HttpFoundation\IpUtils;
use Throwable;

/**
 * "Local" of the access log (docs/16 §8.1, 8-13): private/reserved addresses are `internal`; public ones get the
 * country from the local DB-IP Lite database (`magicdns:geoip:update`), or just `external` without it.
 */
final class GeoIp
{
    private static ?Reader $reader = null;

    private static bool $opened = false;

    public static function path(): string
    {
        return storage_path('app/geoip/dbip-country-lite.mmdb');
    }

    /**
     * @return array{network: 'internal'|'external', country: string|null}
     */
    public static function locate(?string $ip): array
    {
        if ($ip === null || $ip === '' || IpUtils::isPrivateIp($ip)) {
            return ['network' => 'internal', 'country' => null];
        }

        try {
            $record = self::reader()?->get($ip);
        } catch (Throwable) {
            $record = null;
        }

        $country = is_array($record) ? ($record['country']['iso_code'] ?? null) : null;

        return ['network' => 'external', 'country' => is_string($country) ? $country : null];
    }

    /**
     * Forgets the open database (after an update, and between tests).
     */
    public static function reset(): void
    {
        self::$reader?->close();
        [self::$reader, self::$opened] = [null, false];
    }

    private static function reader(): ?Reader
    {
        if (! self::$opened) {
            self::$opened = true;
            self::$reader = is_file(self::path()) ? new Reader(self::path()) : null;
        }

        return self::$reader;
    }
}
