<?php

declare(strict_types=1);

namespace Modules\Zones\Support;

/**
 * Domain-name syntax per RFC 1035 §2.3.4 / RFC 2181 §11, stored as lowercase FQDN with trailing dot.
 */
final class DomainName
{
    private const MAX_LENGTH = 253;

    private const MAX_LABEL = 63;

    /**
     * Absolute FQDN ("example.com" or "example.com.") → "example.com.", or null when invalid.
     */
    public static function absolute(string $name, bool $allowWildcard = false): ?string
    {
        $name = rtrim(strtolower(trim($name)), '.');

        return self::isValid($name, $allowWildcard) ? $name.'.' : null;
    }

    /**
     * Owner name relative to the zone ("@", "", "www", "a.b") or absolute inside the zone ("www.example.com.").
     * Returns the FQDN, or null when invalid or outside the zone.
     */
    public static function owner(string $name, string $zone): ?string
    {
        $name = strtolower(trim($name));
        $zone = strtolower($zone);

        if ($name === '' || $name === '@') {
            return $zone;
        }

        $fqdn = str_ends_with($name, '.') ? $name : $name.'.'.$zone;

        if ($fqdn !== $zone && ! str_ends_with($fqdn, '.'.$zone)) {
            return null;
        }

        return self::absolute($fqdn, allowWildcard: true);
    }

    private static function isValid(string $name, bool $allowWildcard): bool
    {
        if ($name === '' || strlen($name) > self::MAX_LENGTH) {
            return false;
        }

        $labels = explode('.', $name);

        foreach ($labels as $i => $label) {
            if ($allowWildcard && $i === 0 && $label === '*') {
                continue;
            }

            // LDH plus underscore (service labels such as _dmarc); no leading/trailing hyphen.
            if (strlen($label) > self::MAX_LABEL || ! preg_match('/^[a-z0-9_]([a-z0-9_-]*[a-z0-9_])?$/', $label)) {
                return false;
            }
        }

        return true;
    }
}
