<?php

declare(strict_types=1);

namespace Modules\Filtering\Actions;

use Carbon\CarbonInterface;
use Illuminate\Support\Facades\DB;
use Modules\Core\Support\Dialect;
use Modules\Filtering\Contracts\RpzConsumers;
use Modules\Filtering\Events\FilterBundlePublishedEvent;
use Modules\Filtering\Models\BlocklistContent;
use Modules\Filtering\Models\FilterBundle;
use Modules\Filtering\Models\FilterPolicy;
use Modules\Filtering\Models\FilterRewrite;
use Modules\Filtering\Models\FilterRule;
use Modules\Filtering\Settings\FilteringSettings;
use Modules\Filtering\Support\WeeklySchedule;
use Modules\Zones\Contracts\TsigKeyring;

/**
 * Builds the bundle of docs/10 §3 and stores it as revision N+1, then `pg_notify('magicdns_filter_changed')`
 * (delivered at commit). An unchanged bundle keeps the current revision. Keeps the last KEEP revisions.
 */
final class CompileFilterBundleAction
{
    /** TSIG key of the RPZ transfer (docs/16 C8). */
    public const string RPZ_KEY = 'rpz-magicdns.';

    public function __construct(private RpzConsumers $consumers, private TsigKeyring $keys) {}

    private const KEEP = 10;

    public function handle(?CarbonInterface $now = null): FilterBundle
    {
        return DB::transaction(function () use ($now): FilterBundle {
            // Serializes compilers so two mutations never race for the same revision.
            // SQLite serializes writers already; MySQL locks the latest bundle row (gap lock covers the next revision).
            match (Dialect::driver()) {
                'pgsql' => DB::statement('LOCK TABLE filter_bundles IN EXCLUSIVE MODE'),
                'mysql' => FilterBundle::query()->orderByDesc('revision')->lockForUpdate()->first(),
                default => null,
            };

            $current = FilterBundle::current();
            $body = $this->build($now);

            // jsonb reorders object keys: compare canonical forms, strictly (no "1e3" == "1000").
            if ($current !== null && self::canonical(array_diff_key($current->bundle, ['revision' => true])) === self::canonical($body)) {
                return $current;
            }

            $revision = ($current->revision ?? 0) + 1;
            $bundle = FilterBundle::query()->create(['revision' => $revision, 'bundle' => ['revision' => $revision, ...$body]]);
            FilterBundle::query()->where('revision', '<=', $revision - self::KEEP)->delete();

            Dialect::notify('magicdns_filter_changed', ['revision' => $revision]);
            DB::afterCommit(fn () => FilterBundlePublishedEvent::dispatch($revision));

            return $bundle;
        });
    }

    /**
     * Objects with sorted keys (recursively); lists keep their order.
     *
     * @param  array<array-key, mixed>  $value
     * @return array<array-key, mixed>
     */
    private static function canonical(array $value): array
    {
        $value = array_map(fn (mixed $v): mixed => is_array($v) ? self::canonical($v) : $v, $value);
        if (! array_is_list($value)) {
            ksort($value);
        }

        return $value;
    }

    /**
     * Bundle body without `revision`.
     *
     * @return array<string, mixed>
     */
    public function build(?CarbonInterface $now = null): array
    {
        $policies = FilterPolicy::query()
            ->where('enabled', true)
            ->with(['rules' => fn ($q) => $q->where('enabled', true)->orderBy('id')])
            ->orderBy('priority')
            // Byte order, like the nodes (Rust `String` ordering): ties resolve the same everywhere.
            ->orderByRaw(match (Dialect::driver()) {
                'pgsql' => 'name COLLATE "C"',
                'mysql' => 'name COLLATE utf8mb4_bin',
                default => 'name COLLATE BINARY',
            })
            ->get();

        // Enabled, already downloaded and referenced by an enabled policy.
        $lists = BlocklistContent::query()
            ->join('blocklists', 'blocklists.id', '=', 'blocklist_contents.blocklist_id')
            ->where('blocklists.enabled', true)
            ->whereIn('blocklists.id', $policies->pluck('blocklist_ids')->flatten()->unique()->values())
            ->orderBy('blocklists.priority')
            ->orderBy('blocklists.id')
            ->get(['blocklists.id', 'blocklist_contents.sha256', 'blocklists.rules_count', 'blocklists.action'])
            // docs/16 C37: `action` (nxdomain|nodata|redirect|log_only) overrides the policy's block mode; null = policy.
            ->map(fn (BlocklistContent $c): array => ['id' => $c->getAttribute('id'), 'sha256' => $c->sha256, 'entries' => (int) $c->getAttribute('rules_count'), 'action' => $c->getAttribute('action')])
            ->all();
        $listIds = array_column($lists, 'id');

        /** @var array<string, array{name: string, domains: list<string>}> $services */
        $services = (array) config('filtering.services');
        /** @var array<string, array{target: string, domains: list<string>}> $safeSearch */
        $safeSearch = (array) config('filtering.safe_search');

        $settings = app(FilteringSettings::class);
        // docs/16 C40: internal-DNS rewrites; `node_ids` [] = every node (each node applies only its own entries).
        $rewrites = FilterRewrite::query()->where('enabled', true)->orderBy('domain')->orderBy('id')->get()->groupBy(fn (FilterRewrite $r): string => (string) $r->policy_id);

        return [
            // docs/16 C13: editable default; custom_ip answers also go to policies that set no address of their own.
            'default_block_mode' => $settings->default_block_mode,
            'default_custom_ipv4' => $settings->default_block_ipv4,
            'default_custom_ipv6' => $settings->default_block_ipv6,
            'blocklists' => $lists,
            'global_rules' => FilterRule::query()->whereNull('policy_id')->where('enabled', true)->orderBy('id')->get()
                ->map($this->rule(...))->all(),
            'policies' => $policies->map(fn (FilterPolicy $p): array => [
                'id' => $p->id,
                'name' => $p->name,
                'priority' => $p->priority,
                'cidrs' => [...$p->target_cidrs_v4, ...$p->target_cidrs_v6],
                'macs' => $p->target_macs,
                'client_ids' => $p->target_client_ids,
                'block_mode' => $p->block_mode->value,
                'custom_ipv4' => $p->custom_block_ipv4 ?? ($p->block_mode->value === 'custom_ip' ? $settings->default_block_ipv4 : null),
                'custom_ipv6' => $p->custom_block_ipv6 ?? ($p->block_mode->value === 'custom_ip' ? $settings->default_block_ipv6 : null),
                // In list order (blocklists.priority): the nodes and the RPZ export take the first list that blocks a name.
                'blocklist_ids' => array_values(array_intersect($listIds, $p->blocklist_ids)),
                'rules' => [...$p->rules->map($this->rule(...))->all(), ...$this->serviceRules($p->blocked_services, $services)],
                'rewrites' => [
                    ...($p->safe_search_enabled ? $this->rewrites($safeSearch) : []),
                    ...$rewrites->get($p->id, collect())->map(fn (FilterRewrite $r): array => $r->toBundle())->all(),
                ],
                'schedule' => $p->schedule === null ? null : WeeklySchedule::toUtcWindows($p->schedule, $now),
                'log_mode' => $p->log_mode->value,
            ])->values()->all(),
            'global_rewrites' => $rewrites->get('', collect())->map(fn (FilterRewrite $r): array => $r->toBundle())->values()->all(),
            ...$this->rpzExport(),
        ];
    }

    /**
     * `rpz_export` (docs/16 C8/A12) only while some external node loads the bundle as RPZ: the magic-dnsd nodes then
     * serve the zone by AXFR to those addresses (TSIG `rpz-magicdns`, created on demand) and NOTIFY them.
     *
     * @return array{rpz_export?: array{zone: string, tsig: array{name: string, algorithm: string, secret: string}, allow: list<string>, also_notify: list<string>}}
     */
    private function rpzExport(): array
    {
        $consumers = $this->consumers->addresses();
        if ($consumers === []) {
            return [];
        }

        return ['rpz_export' => [
            'zone' => rtrim(app(FilteringSettings::class)->rpz_zone_name, '.').'.',
            'tsig' => $this->keys->ensure(self::RPZ_KEY),
            'allow' => array_map(fn (string $ip): string => $ip.(str_contains($ip, ':') ? '/128' : '/32'), $consumers),
            'also_notify' => array_map(fn (string $ip): string => (str_contains($ip, ':') ? '['.$ip.']' : $ip).':53', $consumers),
        ]];
    }

    /**
     * Blocked services → `deny`/`wildcard` on each base domain (domain and subdomains).
     *
     * @param  list<string>  $keys
     * @param  array<string, array{name: string, domains: list<string>}>  $services
     * @return list<array{action: string, type: string, pattern: string}>
     */
    private function serviceRules(array $keys, array $services): array
    {
        $rules = [];
        foreach ($keys as $key) {
            foreach ($services[$key]['domains'] ?? [] as $domain) {
                $rules[] = ['action' => 'deny', 'type' => 'wildcard', 'pattern' => $domain];
            }
        }

        return $rules;
    }

    /**
     * @param  array<string, array{target: string, domains: list<string>}>  $safeSearch
     * @return list<array{domain: string, target: string}>
     */
    private function rewrites(array $safeSearch): array
    {
        $rewrites = [];
        foreach ($safeSearch as $provider) {
            foreach ($provider['domains'] as $domain) {
                $rewrites[] = ['domain' => $domain, 'target' => $provider['target']];
            }
        }

        return $rewrites;
    }

    /**
     * @return array{action: string, type: string, pattern: string}
     */
    private function rule(FilterRule $rule): array
    {
        return ['action' => $rule->action->value, 'type' => $rule->match_type->value, 'pattern' => $rule->pattern];
    }
}
