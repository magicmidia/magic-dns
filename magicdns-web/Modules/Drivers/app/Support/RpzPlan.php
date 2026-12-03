<?php

declare(strict_types=1);

namespace Modules\Drivers\Support;

/**
 * RPZ consumers of the filter bundle (BIND9 `response-policy`, PowerDNS Recursor `rpzPrimary`, docs/16 C8/A12). The
 * magic-dnsd nodes serve the zone of `rpz_export`; the drivers only point the engine at it. What RPZ cannot carry
 * (docs/16 A12 mapping) comes back as sync warnings.
 *
 * @phpstan-type RpzExport array{zone: string, tsig: array{name: string, algorithm: string, secret: string}, allow: list<string>, also_notify: list<string>}
 */
final class RpzPlan
{
    /**
     * @param  list<array<string, mixed>>  $policies  bundle policies
     * @param  list<array{action: string, type: string, pattern: string}>  $globalRules
     * @return list<string>
     */
    public static function warnings(array $policies, array $globalRules = []): array
    {
        $warnings = [];
        $regex = count(array_filter($globalRules, fn (array $r): bool => $r['type'] === 'regex'));

        foreach ($policies as $policy) {
            $name = (string) ($policy['name'] ?? '');
            if (($policy['cidrs'] ?? []) !== [] || ($policy['macs'] ?? []) !== [] || ($policy['client_ids'] ?? []) !== []) {
                $warnings[] = __('Policy :policy targets specific clients and is not exported to RPZ.', ['policy' => $name]);

                continue;
            }
            if (($policy['block_mode'] ?? null) === 'refused') {
                $warnings[] = __('Policy :policy blocks with REFUSED, which RPZ answers as NXDOMAIN.', ['policy' => $name]);
            }
            $regex += count(array_filter((array) ($policy['rules'] ?? []), fn (mixed $r): bool => is_array($r) && ($r['type'] ?? null) === 'regex'));
        }

        if ($regex > 0) {
            $warnings[] = __('RPZ has no regular expressions: :count regex rules are not exported.', ['count' => (string) $regex]);
        }

        return $warnings;
    }

    /**
     * Whether `named-checkconf -p` output has a `response-policy` statement citing $zone (no trailing dot).
     */
    public static function bindCitesZone(string $config, string $zone): bool
    {
        return preg_match('/response-policy\s*\{[^}]*zone\s+"?'.preg_quote(rtrim($zone, '.'), '/').'\.?"?\s*[;\s]/i', $config) === 1;
    }

    /**
     * Lua line for the recursor config (`recursor.lua_config_file`) that loads the zone from $primary. The TSIG
     * secret is a placeholder: warnings are stored and shown, secrets never are.
     *
     * @param  RpzExport  $rpz
     */
    public static function recursorLua(array $rpz, string $primary): string
    {
        return sprintf('rpzPrimary({"%s"}, "%s", {tsigname="%s", tsigalgo="%s", tsigsecret="<%s>"})',
            $primary, rtrim($rpz['zone'], '.').'.', rtrim($rpz['tsig']['name'], '.').'.', $rpz['tsig']['algorithm'], __('secret of TSIG key :key', ['key' => $rpz['tsig']['name']]));
    }
}
