<?php

declare(strict_types=1);

namespace Modules\Filtering\Support;

/**
 * `log_mode` of the policy that applies to a client (docs/11 §2), for query logs read from external engines
 * (docs/16 C15): the first bundle policy without targets or with a CIDR containing the IP, like magic-dnsd.
 * shortcut: MAC/client-id targets and schedules are ignored (external engines do not report them), upgrade if an
 * engine starts reporting them.
 */
final class ClientLogMode
{
    /**
     * Client IP as it may be stored: `full` keeps it, `truncate` keeps the /24 (IPv4) or /48 (IPv6) network address,
     * `none` drops it.
     *
     * @param  list<array<string, mixed>>  $policies  bundle policies, in bundle order
     */
    public static function apply(array $policies, ?string $ip): ?string
    {
        if ($ip === null || filter_var($ip, FILTER_VALIDATE_IP) === false) {
            return null;
        }

        $mode = 'full';
        foreach ($policies as $policy) {
            $cidrs = (array) ($policy['cidrs'] ?? []);
            $untargeted = $cidrs === [] && ($policy['macs'] ?? []) === [] && ($policy['client_ids'] ?? []) === [];
            if ($untargeted || array_filter($cidrs, fn (mixed $c): bool => is_string($c) && IpNetwork::contains($c, $ip)) !== []) {
                $mode = (string) ($policy['log_mode'] ?? 'full');

                break;
            }
        }

        return match ($mode) {
            'none' => null,
            'truncate' => explode('/', (string) IpNetwork::normalize($ip.(str_contains($ip, ':') ? '/48' : '/24'), str_contains($ip, ':') ? 6 : 4))[0],
            default => $ip,
        };
    }
}
