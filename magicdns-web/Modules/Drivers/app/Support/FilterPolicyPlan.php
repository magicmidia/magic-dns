<?php

declare(strict_types=1);

namespace Modules\Drivers\Support;

/**
 * Bundle policies (docs/10 §3, already in priority order) for engines that pick a client's settings by target instead
 * of by priority (AdGuard persistent clients, Pi-hole groups). Priority survives as: a target already claimed by an
 * earlier policy is dropped, the first policy without targets is the catch-all and everything after it is unreachable.
 * Features without an equivalent (schedules, per-policy block modes) become warnings.
 *
 * @phpstan-type Policy array<string, mixed>
 * @phpstan-type Targeted array{policy: Policy, name: string, cidrs: list<string>, macs: list<string>, client_ids: list<string>}
 */
final readonly class FilterPolicyPlan
{
    /**
     * @param  list<Targeted>  $targeted
     * @param  Policy|null  $catchAll
     * @param  list<string>  $warnings
     */
    private function __construct(public array $targeted, public ?array $catchAll, public array $warnings) {}

    /**
     * @param  list<Policy>  $policies
     */
    public static function from(array $policies, string $defaultBlockMode): self
    {
        $targeted = [];
        $catchAll = null;
        $warnings = [];
        $claimed = [];

        foreach ($policies as $policy) {
            $name = (string) ($policy['name'] ?? '');
            if ($catchAll !== null) {
                $warnings[] = __('Policy ":name" is never reached after ":other", which has no targets; skipped.', ['name' => $name, 'other' => (string) $catchAll['name']]);

                continue;
            }
            if (($policy['schedule'] ?? null) !== null) {
                $warnings[] = __('Policy ":name": schedules are not supported; the policy is always active.', ['name' => $name]);
            }
            $mode = (string) ($policy['block_mode'] ?? $defaultBlockMode);
            if ($mode !== $defaultBlockMode) {
                $warnings[] = __('Policy ":name": block mode ":mode" is not supported per client; the server-wide mode applies.', ['name' => $name, 'mode' => $mode]);
            }

            $targets = [];
            foreach (['cidrs', 'macs', 'client_ids'] as $kind) {
                $targets[$kind] = [];
                foreach ((array) ($policy[$kind] ?? []) as $target) {
                    $target = strtolower((string) $target);
                    if (isset($claimed[$target])) {
                        $warnings[] = __('Policy ":name": :target already belongs to ":other"; skipped.', ['name' => $name, 'target' => $target, 'other' => $claimed[$target]]);

                        continue;
                    }
                    $claimed[$target] = $name;
                    $targets[$kind][] = $target;
                }
            }

            if ((array) ($policy['cidrs'] ?? []) === [] && (array) ($policy['macs'] ?? []) === [] && (array) ($policy['client_ids'] ?? []) === []) {
                $catchAll = $policy;
            } elseif (array_merge(...array_values($targets)) !== []) { // all claimed: the warnings above explain it

                $targeted[] = ['policy' => $policy, 'name' => $name, ...$targets];
            }
        }

        return new self($targeted, $catchAll, $warnings);
    }
}
