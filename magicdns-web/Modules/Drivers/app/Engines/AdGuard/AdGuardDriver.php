<?php

declare(strict_types=1);

namespace Modules\Drivers\Engines\AdGuard;

use Carbon\CarbonImmutable;
use Illuminate\Http\Client\PendingRequest;
use Modules\Drivers\Contracts\AuthoritativeDriverInterface;
use Modules\Drivers\Contracts\FilteringDriverInterface;
use Modules\Drivers\Data\ConnectionTestResult;
use Modules\Drivers\Data\CredentialField;
use Modules\Drivers\Data\DriverCapabilitiesDTO;
use Modules\Drivers\Data\NodeHealthDTO;
use Modules\Drivers\Data\QueryLogPage;
use Modules\Drivers\Data\SyncResult;
use Modules\Drivers\Data\ZoneDTO;
use Modules\Drivers\Support\DriverConnection;
use Modules\Drivers\Support\DriverException;
use Modules\Drivers\Support\DriverHttp;
use Modules\Drivers\Support\FilterPolicyPlan;
use Modules\Drivers\Support\LocalRecords;

/**
 * AdGuard Home 0.107+ over `/control/*` (Basic auth), docs/13 §3 and §6. What MagicDNS manages: rewrites inside the
 * linked zones, filters and persistent clients named `MagicDNS: …`, and the user rules between the two markers.
 * Everything else on the server is left alone.
 */
final readonly class AdGuardDriver implements AuthoritativeDriverInterface, FilteringDriverInterface
{
    public const string PREFIX = 'MagicDNS: ';

    public const string RULES_BEGIN = '! >>> MagicDNS managed rules (do not edit) >>>';

    public const string RULES_END = '! <<< MagicDNS managed rules <<<';

    private const string ENGINE = 'AdGuard Home';

    /** MagicDNS default_block_mode → AdGuard blocking_mode (custom_ip has no server-wide IPs in the bundle). */
    private const array BLOCK_MODES = ['zero_ip' => 'null_ip', 'nxdomain' => 'nxdomain', 'refused' => 'refused'];

    private const array SAFE_SEARCH = ['bing', 'duckduckgo', 'ecosia', 'google', 'pixabay', 'yandex', 'youtube'];

    public function __construct(private DriverConnection $connection) {}

    public function key(): string
    {
        return 'adguard';
    }

    public function connection(): DriverConnection
    {
        return $this->connection;
    }

    public function capabilities(): DriverCapabilitiesDTO
    {
        return new DriverCapabilitiesDTO(
            filtering_lists: true, filtering_rules: true, filtering_clients: true, safe_search: true,
            rewrites: true, health: true, cache_flush: true, query_logs: true,
        );
    }

    public function credentialFields(): array
    {
        return [
            DriverHttp::endpointField('http://adguard.example.internal:3000'),
            new CredentialField('username', 'text', 'driver.field.username', required: true),
            new CredentialField('password', 'password', 'driver.field.password', required: true, help: 'driver.field.password.help'),
            DriverHttp::insecureTlsField(),
        ];
    }

    public function testConnection(): ConnectionTestResult
    {
        $start = hrtime(true);

        try {
            $status = $this->get('/status');
        } catch (DriverException $e) {
            return new ConnectionTestResult(ok: false, version: null, message: $e->getMessage(), latency_ms: DriverHttp::elapsedMs($start));
        }

        $ok = isset($status['version'], $status['dns_port']);

        return new ConnectionTestResult(
            ok: $ok,
            version: $ok ? (string) $status['version'] : null,
            message: $ok ? __('Connected to :engine :version.', ['engine' => self::ENGINE, 'version' => (string) $status['version']])
                : __('The endpoint is not :engine.', ['engine' => self::ENGINE]),
            latency_ms: DriverHttp::elapsedMs($start),
        );
    }

    public function getHealthMetrics(): NodeHealthDTO
    {
        $status = $this->get('/status');
        $stats = $this->get('/stats');
        // num_dns_queries covers the stats window: one bucket per hour (or day) in dns_queries.
        $window = count((array) ($stats['dns_queries'] ?? [])) * (($stats['time_units'] ?? 'hours') === 'days' ? 86400 : 3600);

        return new NodeHealthDTO(
            online: (bool) ($status['running'] ?? true),
            version: isset($status['version']) ? (string) $status['version'] : null,
            uptime_s: isset($status['start_time']) ? max(0, (int) ((microtime(true) * 1000 - (float) $status['start_time']) / 1000)) : null,
            qps: $window > 0 ? round((int) ($stats['num_dns_queries'] ?? 0) / $window, 3) : null,
            details: [
                'protection_enabled' => (bool) ($status['protection_enabled'] ?? false),
                'num_dns_queries' => (int) ($stats['num_dns_queries'] ?? 0),
                'num_blocked_filtering' => (int) ($stats['num_blocked_filtering'] ?? 0),
                'avg_processing_time' => (float) ($stats['avg_processing_time'] ?? 0),
            ],
        );
    }

    /**
     * AdGuard clears its whole cache ($domain is ignored).
     */
    public function flushCache(?string $domain = null): bool
    {
        $response = DriverHttp::send(fn () => $this->http()->post('/cache_clear'), allowMissing: true);
        if (DriverHttp::isMissing($response)) {
            throw new DriverException(__('This :engine version cannot clear its cache through the API; upgrade it.', ['engine' => self::ENGINE]), retryable: false);
        }

        return true;
    }

    public function pushZone(ZoneDTO $zone): SyncResult
    {
        $local = LocalRecords::fromZone($zone, self::ENGINE, wildcards: true);

        return SyncResult::applied($this->convergeRewrites($local), $local->warnings);
    }

    public function deleteZone(string $zoneName): SyncResult
    {
        return SyncResult::applied($this->convergeRewrites(LocalRecords::owner($zoneName)));
    }

    public function pullZones(): array
    {
        return [];
    }

    public function enableDnssec(string $zoneName, array $options = []): SyncResult
    {
        return new SyncResult(ok: false, message: __('DNSSEC is not supported by :engine.', ['engine' => self::ENGINE]));
    }

    /**
     * Filters by URL, named `MagicDNS: <list>`. AdGuard downloads a list when it is added: a list it cannot fetch is a
     * warning (the next revision tries again), not a failed sync.
     */
    public function syncBlocklists(array $blocklistBundles): SyncResult
    {
        $managed = [];
        $foreign = [];
        foreach ((array) ($this->get('/filtering/status')['filters'] ?? []) as $filter) {
            if (str_starts_with((string) $filter['name'], self::PREFIX)) {
                $managed[(string) $filter['url']] = $filter;
            } else {
                $foreign[(string) $filter['url']] = true;
            }
        }

        $desired = [];
        foreach ($blocklistBundles as $list) {
            $desired[$list['url']] = self::PREFIX.$list['name'];
        }

        $changes = 0;
        $warnings = [];
        foreach (array_diff_key($managed, $desired) as $url => $filter) {
            $this->post('/filtering/remove_url', ['url' => $url, 'whitelist' => false]);
            $changes++;
        }

        foreach ($desired as $url => $name) {
            $current = $managed[$url] ?? null;
            if (isset($foreign[$url])) {
                $warnings[] = __('List :url already exists on the server outside MagicDNS; left as is.', ['url' => $url]);

                continue;
            }
            if ($current !== null && $current['name'] === $name && (bool) $current['enabled']) {
                continue;
            }

            try {
                // Both calls download the list, which may take longer than the usual 5 s.
                $current === null
                    ? $this->post('/filtering/add_url', ['name' => $name, 'url' => $url, 'whitelist' => false], timeout: 60)
                    : $this->post('/filtering/set_url', ['url' => $url, 'whitelist' => false, 'data' => ['name' => $name, 'url' => $url, 'enabled' => true]], timeout: 60);
                $changes++;
            } catch (DriverException $e) {
                if ($e->retryable) {
                    throw $e;
                }
                $warnings[] = __('List ":name" was not applied: :error', ['name' => $name, 'error' => $e->getMessage()]);
            }
        }

        return SyncResult::applied($changes, $warnings);
    }

    /**
     * Targeted policies → persistent clients (CIDRs, MACs, Client IDs; Safe Search when the policy has it). Rules →
     * user rules with `$important` (MagicDNS rules beat list exceptions) and `client=` for the policy's client; the
     * catch-all policy excludes the targeted clients. Blocked services arrive already expanded into deny rules.
     */
    public function syncFilterPolicies(array $policies): SyncResult
    {
        $plan = FilterPolicyPlan::from($policies['policies'], $policies['default_block_mode']);
        $warnings = $plan->warnings;

        if (array_filter($plan->targeted, fn (array $t): bool => (array) ($t['policy']['blocklist_ids'] ?? []) !== []) !== []) {
            $warnings[] = __('Blocklists apply to every client on :engine (lists are not per client).', ['engine' => self::ENGINE]);
        }
        if ($plan->catchAll !== null && (array) ($plan->catchAll['rewrites'] ?? []) !== []) {
            $warnings[] = __('Policy ":name": Safe Search for every client is not applied; enable it in the :engine settings.', ['name' => (string) $plan->catchAll['name'], 'engine' => self::ENGINE]);
        }

        [$clients, $clientWarnings] = $this->syncClients($plan);
        $rules = $this->syncUserRules($policies['global_rules'], $plan);
        [$mode, $modeWarnings] = $this->syncBlockingMode($policies['default_block_mode']);

        return SyncResult::applied($clients + $rules + $mode, [...$warnings, ...$clientWarnings, ...$modeWarnings]);
    }

    /**
     * Safe Search is native per client (syncFilterPolicies); the CNAME rewrites are not needed here.
     */
    public function syncCustomRewrites(array $rewrites): SyncResult
    {
        return SyncResult::applied(0);
    }

    /**
     * Name of the persistent client of a policy; also referenced by `$client='…'` (quotes and separators stripped).
     */
    public static function clientName(string $policyName): string
    {
        return self::PREFIX.trim(str_replace(["'", '"', ',', '|', '\\', '$', '^'], '', $policyName));
    }

    /**
     * One MagicDNS rule as an AdGuard rule.
     *
     * @param  array{action: string, type: string, pattern: string}  $rule
     */
    public static function rule(array $rule, string $clients = ''): string
    {
        $pattern = LocalRecords::name($rule['pattern']);
        $body = match ($rule['type']) {
            'exact' => "|{$pattern}^",
            'regex' => '/'.str_replace('/', '\/', $rule['pattern']).'/',
            default => "||{$pattern}^", // wildcard: `*.d` = subdomains only (`||*.d^`), `d` = domain + subdomains
        };

        return ($rule['action'] === 'allow' ? '@@' : '').$body.'$important'.($clients === '' ? '' : ",client={$clients}");
    }

    /**
     * Rewrites owned by the zone converge to its entries: delete what is not desired (or disabled), add what is missing.
     */
    private function convergeRewrites(LocalRecords $local): int
    {
        $desired = [];
        foreach ($local->entries as $entry) {
            $desired[$entry['name'].' '.$entry['content']] = ['domain' => $entry['name'], 'answer' => $entry['content']];
        }

        $current = [];
        $disabled = [];
        foreach ($this->get('/rewrite/list') as $rewrite) {
            $domain = strtolower((string) $rewrite['domain']);
            if (! $local->owns($domain)) {
                continue;
            }
            $key = $domain.' '.strtolower((string) $rewrite['answer']);
            $current[$key] = ['domain' => (string) $rewrite['domain'], 'answer' => (string) $rewrite['answer']];
            if (($rewrite['enabled'] ?? true) === false) {
                $disabled[$key] = true;
            }
        }

        // rewrite/delete removes every copy of a pair, so a pair with a disabled copy is deleted and added again.
        $delete = array_diff_key($current, array_diff_key($desired, $disabled));
        $add = array_diff_key($desired, array_diff_key($current, $delete));

        foreach ($delete as $rewrite) {
            $this->post('/rewrite/delete', $rewrite);
        }
        foreach ($add as $rewrite) {
            $this->post('/rewrite/add', $rewrite);
        }

        return count($delete) + count($add);
    }

    /**
     * @return array{int, list<string>} changes, warnings
     */
    private function syncClients(FilterPolicyPlan $plan): array
    {
        $warnings = [];
        $managed = [];
        foreach ((array) ($this->get('/clients')['clients'] ?? []) as $client) {
            if (str_starts_with((string) $client['name'], self::PREFIX)) {
                $managed[(string) $client['name']] = $client;
            }
        }

        $changes = 0;
        $desired = [];
        foreach ($plan->targeted as $target) {
            $desired[self::clientName($target['name'])] = $target;
        }

        foreach (array_diff_key($managed, $desired) as $name => $client) {
            $this->post('/clients/delete', ['name' => $name]);
            $changes++;
        }

        $globals = null;
        foreach ($desired as $name => $target) {
            $ids = [...$target['cidrs'], ...$target['macs'], ...$target['client_ids']];
            $safeSearch = (array) ($target['policy']['rewrites'] ?? []) !== [];
            $current = $managed[$name] ?? null;

            if ($current !== null && self::sorted((array) $current['ids']) === self::sorted($ids)
                && (bool) $current['use_global_settings'] === ! $safeSearch && (bool) ($current['safe_search']['enabled'] ?? false) === $safeSearch) {
                continue;
            }

            // Own settings (needed for Safe Search) keep the server's global Safe Browsing / Parental choices.
            $globals ??= $safeSearch ? [
                'safebrowsing' => (bool) ($this->get('/safebrowsing/status')['enabled'] ?? false),
                'parental' => (bool) ($this->get('/parental/status')['enabled'] ?? false),
            ] : null;
            $data = [
                'name' => $name,
                'ids' => $ids,
                'use_global_settings' => ! $safeSearch,
                'filtering_enabled' => true,
                'safebrowsing_enabled' => $globals['safebrowsing'] ?? false,
                'parental_enabled' => $globals['parental'] ?? false,
                'safe_search' => ['enabled' => $safeSearch, ...array_fill_keys(self::SAFE_SEARCH, true)],
                'use_global_blocked_services' => true,
                'blocked_services' => [],
                'tags' => [],
                'upstreams' => [],
            ];

            try {
                $current === null ? $this->post('/clients/add', $data) : $this->post('/clients/update', ['name' => $name, 'data' => $data]);
                $changes++;
            } catch (DriverException $e) {
                if ($e->retryable) {
                    throw $e;
                }
                // e.g. an ID already used by a client created outside MagicDNS.
                $warnings[] = __('Policy ":name" was not applied as a client: :error', ['name' => $target['name'], 'error' => $e->getMessage()]);
            }
        }

        return [$changes, $warnings];
    }

    /**
     * @param  list<array{action: string, type: string, pattern: string}>  $globalRules
     */
    private function syncUserRules(array $globalRules, FilterPolicyPlan $plan): int
    {
        $lines = array_map(fn (array $r): string => self::rule($r), $globalRules);
        foreach ($plan->targeted as $target) {
            foreach ((array) ($target['policy']['rules'] ?? []) as $rule) {
                $lines[] = self::rule($rule, "'".self::clientName($target['name'])."'");
            }
        }
        if ($plan->catchAll !== null) {
            $others = implode('|', array_map(fn (array $t): string => "~'".self::clientName($t['name'])."'", $plan->targeted));
            foreach ((array) ($plan->catchAll['rules'] ?? []) as $rule) {
                $lines[] = self::rule($rule, $others);
            }
        }

        $current = array_values(array_map('strval', (array) ($this->get('/filtering/status')['user_rules'] ?? [])));
        $kept = [];
        $inBlock = false;
        foreach ($current as $line) {
            if ($line === self::RULES_BEGIN || $line === self::RULES_END) {
                $inBlock = $line === self::RULES_BEGIN;

                continue;
            }
            if (! $inBlock) {
                $kept[] = $line;
            }
        }

        $lines = array_values(array_unique($lines));
        $rules = $lines === [] ? $kept : [...$kept, self::RULES_BEGIN, ...$lines, self::RULES_END];
        if ($rules === $current) {
            return 0;
        }

        $this->post('/filtering/set_rules', ['rules' => $rules]);

        return max(1, count(array_diff($rules, $current)) + count(array_diff($current, $rules)));
    }

    /**
     * @return array{int, list<string>} changes, warnings
     */
    private function syncBlockingMode(string $defaultBlockMode): array
    {
        $mode = self::BLOCK_MODES[$defaultBlockMode] ?? null;
        if ($mode === null) {
            return [0, [__('Block mode ":mode" has no server-wide equivalent on :engine; left unchanged.', ['mode' => $defaultBlockMode, 'engine' => self::ENGINE])]];
        }
        if (($this->get('/dns_info')['blocking_mode'] ?? null) === $mode) {
            return [0, []];
        }

        $this->post('/dns_config', ['blocking_mode' => $mode]);

        return [1, []];
    }

    /**
     * @param  array<int|string, mixed>  $values
     * @return list<string>
     */
    private static function sorted(array $values): array
    {
        $values = array_map(fn (mixed $v): string => strtolower((string) $v), array_values($values));
        sort($values);

        return $values;
    }

    /**
     * `GET /control/querylog` pages backwards (newest first, `older_than`) until the cursor (time of the newest entry
     * already read) or $limit. Over $limit new entries in one poll: the newest win (docs/16 C15 cap).
     */
    public function fetchQueryLogs(?string $cursor, int $limit = 1000): QueryLogPage
    {
        $since = $cursor === null ? null : CarbonImmutable::parse($cursor);
        $entries = [];
        $olderThan = null;

        do {
            $page = $this->get('/querylog?'.http_build_query(array_filter(['limit' => min($limit, 500), 'older_than' => $olderThan])));
            $data = array_values(array_filter((array) ($page['data'] ?? []), 'is_array'));
            foreach ($data as $entry) {
                $at = CarbonImmutable::parse((string) ($entry['time'] ?? 'now'))->utc();
                if (($since !== null && $at->lte($since)) || count($entries) >= $limit) {
                    break 2;
                }
                $entries[] = self::queryLog($entry, $at);
            }
            $olderThan = is_string($page['oldest'] ?? null) && $page['oldest'] !== '' ? $page['oldest'] : null;
        } while ($data !== [] && $olderThan !== null);

        return new QueryLogPage(array_reverse($entries), $entries === [] ? $cursor : $entries[0]['logged_at']);
    }

    /**
     * @param  array<array-key, mixed>  $e
     * @return array{logged_at: string, client_ip: string|null, qname: string, qtype: string, rcode: string, protocol: string, source: string, latency_us: int, matched_rule: string|null, answers: list<string>, ede_code: int|null}
     */
    public static function queryLog(array $e, CarbonImmutable $at): array
    {
        $reason = (string) ($e['reason'] ?? '');
        $source = match (true) {
            str_starts_with($reason, 'Rewrite') || $reason === 'FilteredSafeSearch' => 'rewrite',
            str_starts_with($reason, 'Filtered') => 'blocked',
            (bool) ($e['cached'] ?? false) => 'cache',
            default => 'upstream',
        };
        $client = (string) ($e['client'] ?? '');
        $answers = array_map(fn (array $a): string => (string) ($a['value'] ?? ''), array_slice(array_values(array_filter((array) ($e['answer'] ?? []), 'is_array')), 0, 8));
        $rule = $e['rules'][0]['text'] ?? null;

        return [
            'logged_at' => $at->format('Y-m-d\TH:i:s.u\Z'),
            'client_ip' => filter_var($client, FILTER_VALIDATE_IP) !== false ? $client : null,
            'qname' => LocalRecords::name((string) ($e['question']['name'] ?? '')).'.',
            'qtype' => strtoupper((string) ($e['question']['type'] ?? '')),
            'rcode' => strtoupper((string) ($e['status'] ?? 'NOERROR')),
            'protocol' => in_array($e['client_proto'] ?? '', ['dot', 'doh', 'doq'], true) ? (string) $e['client_proto'] : 'udp',
            'source' => $source,
            'latency_us' => (int) round((float) ($e['elapsedMs'] ?? 0) * 1000),
            'matched_rule' => is_string($rule) ? mb_substr($rule, 0, 255) : null,
            'answers' => $answers,
            'ede_code' => null,
        ];
    }

    /**
     * @return array<int|string, mixed>
     */
    private function get(string $path): array
    {
        return (array) DriverHttp::send(fn () => $this->http()->get($path))->json();
    }

    /**
     * @param  array<string, mixed>  $body
     */
    private function post(string $path, array $body, ?int $timeout = null): void
    {
        DriverHttp::send(fn () => $this->http()->when($timeout !== null, fn (PendingRequest $r) => $r->timeout((int) $timeout))->post($path, $body));
    }

    private function http(): PendingRequest
    {
        return DriverHttp::client($this->connection, '/control')
            ->withBasicAuth((string) $this->connection->credential('username', ''), (string) $this->connection->credential('password', ''));
    }
}
