<?php

declare(strict_types=1);

namespace Modules\Filtering\Support;

/**
 * Domain names as the filter engine sees them (docs/10 §2): lowercase, ASCII (punycode), no trailing dot.
 */
final class FilterDomain
{
    private const MAX_LENGTH = 253;

    /**
     * Normalized name, or null when invalid (label > 63, name > 253, characters outside LDH/`_`, IP address).
     */
    public static function normalize(string $name): ?string
    {
        $name = rtrim(strtolower(trim($name)), '.');

        if ($name === '' || filter_var($name, FILTER_VALIDATE_IP) !== false) {
            return null;
        }

        if (preg_match('/[^\x20-\x7e]/', $name) === 1) {
            // shortcut: without ext-intl non-ASCII names are dropped; the extension is a platform requirement in production.
            $ascii = function_exists('idn_to_ascii') ? idn_to_ascii($name, IDNA_DEFAULT, INTL_IDNA_VARIANT_UTS46) : false;
            if ($ascii === false) {
                return null;
            }
            $name = strtolower($ascii);
        }

        if (strlen($name) > self::MAX_LENGTH) {
            return null;
        }

        foreach (explode('.', $name) as $label) {
            if (preg_match('/^[a-z0-9_-]{1,63}$/', $label) !== 1) {
                return null;
            }
        }

        return $name;
    }
}
