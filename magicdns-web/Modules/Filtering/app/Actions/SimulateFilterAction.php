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
     * @return array{action: string, policy: array{id: string, name: string}|null, source: array{kind: string, detail: string|null, blocklist?: array{id: string, name: string}}, block_mode: string|null}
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

        /** @var array{default_block_mode: string, global_rules: list<array{action: string, type: string, pattern: string}>, policies: list<array<string, mixed>>} $bundle */
        $bundle = FilterBundle::current()->bundle ?? ['default_block_mode' => app(FilteringSettings::class)->default_block_mode, 'global_rules' => [], 'policies' => []];
        $minute = WeeklySchedule::weekMinute($at ?? now());

        $policy = collect($bundle['policies'])->first(fn (array $p): bool => $this->matches($p, $client, $mac, $clientId, $minute));
        $rules = [...$bundle['global_rules'], ...($policy['rules'] ?? [])];
        $blockMode = $policy['block_mode'] ?? $bundle['default_block_mode'];

        $verdict = fn (string $action, string $kind, ?string $detail, array $extra = []): array => [
            'action' => $action,
            'policy' => $policy === null ? null : ['id' => $policy['id'], 'name' => $policy['name']],
            'source' => ['kind' => $kind, 'detail' => $detail, ...$extra],
            'block_mode' => $action === 'block' ? $blockMode : null,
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

        $suffixes = $this->suffixes($name);
        foreach (['@@' => 'pass', '' => 'block'] as $prefix => $action) {
            $hit = $this->listHit($policy['blocklist_ids'] ?? [], array_map(fn (string $s): string => $prefix.$s, $suffixes));
            if ($hit !== null) {
                return $verdict($action, 'blocklist', $hit['entry'], ['blocklist' => ['id' => $hit['id'], 'name' => $hit['name']]]);
            }
        }

        return $verdict('pass', 'none', null);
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
