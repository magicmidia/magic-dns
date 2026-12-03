<?php

declare(strict_types=1);

namespace Modules\Filtering\Actions;

use Carbon\CarbonInterface;
use Illuminate\Support\Facades\DB;
use Illuminate\Validation\ValidationException;
use Modules\Core\Support\Dialect;
use Modules\Filtering\Models\Blocklist;
use Modules\Filtering\Models\FilterBundle;
use Modules\Filtering\Settings\FilteringSettings;
use Modules\Filtering\Support\FilterDomain;
use Modules\Filtering\Support\IpNetwork;
use Modules\Filtering\Support\WeeklySchedule;
use Modules\Filtering\Validators\FilterValidator;

/**
 * docs/10 §1 over the current bundle, answering in the shape of §5. Same code path for Web and API.
 */
final class SimulateFilterAction
{
    /**
     * @return array{action: string, policy: array{id: string, name: string}|null, source: array{kind: string, detail: string|null, blocklist?: array{id: string, name: string}, list_action?: string|null}, block_mode: string|null, log_only: bool}
     *
     * @throws ValidationException
     */
    public function handle(string $domain, string $client, ?string $mac = null, ?CarbonInterface $at = null, ?string $clientId = null): array
    {
        $name = FilterDomain::normalize($domain);
        $client = trim($client);
        $normalizedMac = $mac === null || trim($mac) === '' ? null : FilterValidator::mac($mac);
        $normalizedClientId = $clientId === null || trim($clientId) === '' ? null : FilterValidator::clientId($clientId);

        $errors = array_filter([
            'domain' => $name === null ? __('Invalid domain name.') : null,
            'client' => filter_var($client, FILTER_VALIDATE_IP) === false ? __('Invalid client IP address.') : null,
            'mac' => $normalizedMac === null && $mac !== null && trim($mac) !== '' ? __('Invalid MAC address.') : null,
            'client_id' => $normalizedClientId === null && $clientId !== null && trim($clientId) !== '' ? __('Invalid Client ID.') : null,
        ]);
        $mac = $normalizedMac;
        $clientId = $normalizedClientId;
        if ($errors !== []) {
            throw ValidationException::withMessages($errors);
        }

        /** @var array{default_block_mode: string, default_custom_ipv4?: string|null, default_custom_ipv6?: string|null, blocklists?: list<array{id: string, action?: string|null}>, global_rules: list<array{action: string, type: string, pattern: string}>, policies: list<array<string, mixed>>} $bundle */
        $bundle = FilterBundle::current()->bundle ?? ['default_block_mode' => app(FilteringSettings::class)->default_block_mode, 'global_rules' => [], 'policies' => []];
        $minute = WeeklySchedule::weekMinute($at ?? now());

        $policy = collect($bundle['policies'])->first(fn (array $p): bool => $this->matches($p, $client, $mac, $clientId, $minute));
        $rules = [...$bundle['global_rules'], ...($policy['rules'] ?? [])];
        $blockMode = $policy['block_mode'] ?? $bundle['default_block_mode'];

        $verdict = fn (string $action, string $kind, ?string $detail, array $extra = [], ?string $mode = null, bool $logOnly = false): array => [
            'action' => $action,
            'policy' => $policy === null ? null : ['id' => $policy['id'], 'name' => $policy['name']],
            'source' => ['kind' => $kind, 'detail' => $detail, ...$extra],
            'block_mode' => $action === 'block' ? ($mode ?? $blockMode) : null,
            'log_only' => $logOnly,
        ];

        foreach (['allow' => 'pass', 'deny' => 'block'] as $ruleAction => $action) {
            foreach ($rules as $rule) {
                if ($rule['action'] === $ruleAction && $this->ruleMatches($rule, $name)) {
                    return $verdict($action, 'rule', $rule['pattern']);
                }
            }
        }

        foreach ($policy['rewrites'] ?? [] as $rewrite) {
            if ($rewrite['domain'] === $name) {
                return $verdict('rewrite', 'rewrite', $rewrite['target']);
            }
        }

        // docs/10 §1 item 6 (C37): per-list action; `log_only` lists neither answer nor stop the evaluation, and their
        // exceptions are ignored. Lists are in priority order, so the first blocking list decides.
        $suffixes = $this->suffixes($name);
        /** @var list<string> $listIds */
        $listIds = $policy['blocklist_ids'] ?? [];
        $actions = collect($bundle['blocklists'] ?? [])->mapWithKeys(fn (array $l): array => [$l['id'] => $l['action'] ?? null]);
        $listSource = fn (array $hit): array => ['blocklist' => ['id' => $hit['id'], 'name' => $hit['name']], 'list_action' => $actions->get($hit['id'])];

        $hit = $this->listHit(array_values(array_filter($listIds, fn (string $id): bool => $actions->get($id) !== 'log_only')), array_map(fn (string $s): string => '@@'.$s, $suffixes));
        if ($hit !== null) {
            return $verdict('pass', 'blocklist', $hit['entry'], $listSource($hit));
        }

        $logged = null;
        foreach ($listIds as $id) {
            $hit = $this->listHit([$id], $suffixes);
            if ($hit === null) {
                continue;
            }
            if ($actions->get($id) === 'log_only') {
                $logged ??= $hit;

                continue;
            }

            return $verdict('block', 'blocklist', $hit['entry'], $listSource($hit), $this->listMode($actions->get($id), $blockMode, $policy ?? [], $bundle), $logged !== null);
        }

        return $logged === null
            ? $verdict('pass', 'none', null)
            : $verdict('pass', 'blocklist', $logged['entry'], $listSource($logged), logOnly: true);
    }

    /**
     * Answer of a blocking list: no action = the policy's mode; `redirect` = `custom_ip` with the policy's (or the
     * default) addresses, NODATA without any.
     *
     * @param  array<string, mixed>  $policy
     * @param  array<string, mixed>  $bundle
     */
    private function listMode(?string $action, string $blockMode, array $policy, array $bundle): string
    {
        if ($action !== 'redirect') {
            return $action ?? $blockMode;
        }
        $addresses = array_filter(
            [$policy['custom_ipv4'] ?? null, $policy['custom_ipv6'] ?? null, $bundle['default_custom_ipv4'] ?? null, $bundle['default_custom_ipv6'] ?? null],
            fn (mixed $ip): bool => is_string($ip) && trim($ip) !== '',
        );

        return $addresses === [] ? 'nodata' : 'custom_ip';
    }

    /**
     * @param  array<string, mixed>  $policy
     */
    private function matches(array $policy, string $client, ?string $mac, ?string $clientId, int $minute): bool
    {
        $cidrs = (array) $policy['cidrs'];
        $macs = (array) $policy['macs'];
        // Bundles compiled before Onda 8 have no `client_ids`.
        $clientIds = (array) ($policy['client_ids'] ?? []);
        $targeted = ($cidrs === [] && $macs === [] && $clientIds === [])
            || collect($cidrs)->contains(fn (string $cidr): bool => IpNetwork::contains($cidr, $client))
            || ($mac !== null && in_array($mac, $macs, true))
            || ($clientId !== null && in_array($clientId, $clientIds, true));

        return $targeted && ($policy['schedule'] === null
            || collect((array) $policy['schedule'])->contains(fn (array $w): bool => $minute >= $w[0] && $minute < $w[1]));
    }

    /**
     * @param  array{action: string, type: string, pattern: string}  $rule
     */
    private function ruleMatches(array $rule, string $name): bool
    {
        $pattern = $rule['pattern'];

        return match ($rule['type']) {
            'exact' => $name === $pattern,
            'wildcard' => str_starts_with($pattern, '*.')
                ? str_ends_with($name, substr($pattern, 1))
                : $name === $pattern || str_ends_with($name, '.'.$pattern),
            'regex' => @preg_match(FilterValidator::delimited($pattern), $name) === 1,
            default => false,
        };
    }

    /**
     * "a.b.c" → ["a.b.c", "b.c", "c"].
     *
     * @return list<string>
     */
    private function suffixes(string $name): array
    {
        $labels = explode('.', $name);

        return array_map(fn (int $i): string => implode('.', array_slice($labels, $i)), array_keys($labels));
    }

    /**
     * First list (bundle order) containing one of the entries, most specific entry first.
     * shortcut: strpos over the stored text per candidate; fine for a simulator, not for a hot path.
     *
     * @param  list<string>  $listIds
     * @param  list<string>  $entries
     * @return array{id: string, name: string, entry: string}|null
     */
    private function listHit(array $listIds, array $entries): ?array
    {
        foreach ($listIds as $id) {
            foreach ($entries as $entry) {
                $found = DB::table('blocklist_contents')
                    ->where('blocklist_id', $id)
                    ->whereRaw(match (Dialect::driver()) {
                        'pgsql' => "strpos(E'\\n' || content, ?) > 0",
                        'mysql' => "LOCATE(?, CONCAT('\\n', content)) > 0",
                        default => 'instr(char(10) || content, ?) > 0',
                    }, ["\n".$entry."\n"])
                    ->exists();
                if ($found) {
                    return ['id' => $id, 'name' => (string) Blocklist::query()->whereKey($id)->value('name'), 'entry' => $entry];
                }
            }
        }

        return null;
    }
}
