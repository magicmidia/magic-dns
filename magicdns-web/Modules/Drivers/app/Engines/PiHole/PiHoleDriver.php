<?php

declare(strict_types=1);

namespace Modules\Drivers\Engines\PiHole;

use Carbon\CarbonImmutable;
use Closure;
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
 * Pi-hole v6 over `/api/*` (session per operation, PiHoleSession), docs/13 §3 and §6. What MagicDNS manages: local
 * DNS (`dns.hosts` "IP name") and `dns.cnameRecords` inside the linked zones, and lists, domains and clients whose
 * comment starts with `[MagicDNS`, plus the `magicdns_<policy id>` groups. Everything else is left alone.
 */
final readonly class PiHoleDriver implements AuthoritativeDriverInterface, FilteringDriverInterface
{
    public const string MARK = '[MagicDNS]';

    public const string GROUP_PREFIX = 'magicdns_';

    private const string ENGINE = 'Pi-hole';

    /** Pi-hole's Default group: every client not assigned to another group. */
    private const int DEFAULT_GROUP = 0;

    /** MagicDNS default_block_mode → dns.blocking.mode (no REFUSED; IP answers with Pi-hole's own address). */
    /** FTL query status → MagicDNS source (docs/16 C15); anything else counts as answered upstream. */
    private const array SOURCES = [
        'GRAVITY' => 'blocked', 'REGEX' => 'blocked', 'DENYLIST' => 'blocked', 'EXTERNAL_BLOCKED_IP' => 'blocked',
        'EXTERNAL_BLOCKED_NULL' => 'blocked', 'EXTERNAL_BLOCKED_NXRA' => 'blocked', 'EXTERNAL_BLOCKED_EDE15' => 'blocked',
        'GRAVITY_CNAME' => 'blocked', 'REGEX_CNAME' => 'blocked', 'DENYLIST_CNAME' => 'blocked', 'SPECIAL_DOMAIN' => 'blocked',
        'CACHE' => 'cache', 'CACHE_STALE' => 'cache',
    ];

    private const array BLOCK_MODES = ['zero_ip' => 'NULL', 'nxdomain' => 'NX'];

    public function __construct(private DriverConnection $connection) {}

    public function key(): string
    {
        return 'pihole';
    }

    public function connection(): DriverConnection
    {
        return $this->connection;
    }

    public function capabilities(): DriverCapabilitiesDTO
    {
        return new DriverCapabilitiesDTO(filtering_lists: true, filtering_rules: true, filtering_clients: true, rewrites: true, health: true, cache_flush: true, query_logs: true);
    }

    public function credentialFields(): array
    {
        return [
            DriverHttp::endpointField('http://pihole.example.internal'),
            new CredentialField('password', 'password', 'driver.field.password', required: true, help: 'driver.field.pihole_password.help'),
            DriverHttp::insecureTlsField(),
        ];
    }

    public function testConnection(): ConnectionTestResult
    {
        $start = hrtime(true);

        try {
            $version = self::version($this->session(fn (PiHoleSession $s): array => $s->json('GET', '/info/version')));
        } catch (DriverException $e) {
            return new ConnectionTestResult(ok: false, version: null, message: $e->getMessage(), latency_ms: DriverHttp::elapsedMs($start));
        }

        return new ConnectionTestResult(
            ok: $version !== null,
            version: $version,
            message: $version !== null ? __('Connected to :engine :version.', ['engine' => self::ENGINE, 'version' => $version])
                : __('The endpoint is not :engine.', ['engine' => 'Pi-hole v6']),
            latency_ms: DriverHttp::elapsedMs($start),
        );
    }

    public function getHealthMetrics(): NodeHealthDTO
    {
        [$summary, $version] = $this->session(fn (PiHoleSession $s): array => [$s->json('GET', '/stats/summary'), $s->json('GET', '/info/version')]);

        return new NodeHealthDTO(
            online: true,
            version: self::version($version),
            qps: isset($summary['queries']['frequency']) ? (float) $summary['queries']['frequency'] : null,
            details: [
                'queries_total' => (int) ($summary['queries']['total'] ?? 0),
                'queries_blocked' => (int) ($summary['queries']['blocked'] ?? 0),
                'percent_blocked' => (float) ($summary['queries']['percent_blocked'] ?? 0),
                'domains_being_blocked' => (int) ($summary['gravity']['domains_being_blocked'] ?? 0),
                'active_clients' => (int) ($summary['clients']['active'] ?? 0),
            ],
        );
    }

    /**
     * Pi-hole has no per-name flush: restarting its DNS clears the whole cache ($domain is ignored).
     */
    public function flushCache(?string $domain = null): bool
    {
        $this->session(fn (PiHoleSession $s): array => $s->json('POST', '/action/restartdns'));

        return true;
    }

    public function pushZone(ZoneDTO $zone): SyncResult
    {
        $local = LocalRecords::fromZone($zone, self::ENGINE, wildcards: false);

        return SyncResult::applied($this->session(fn (PiHoleSession $s): int => $this->convergeLocalDns($s, $local)), $local->warnings);
    }

    public function deleteZone(string $zoneName): SyncResult
    {
        return SyncResult::applied($this->session(fn (PiHoleSession $s): int => $this->convergeLocalDns($s, LocalRecords::owner($zoneName))));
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
     * Block lists by address, commented `[MagicDNS:<blocklist id>] <name>` (the id links them to policies in
     * syncFilterPolicies, which assigns their groups and then runs gravity to download new lists).
     */
    public function syncBlocklists(array $blocklistBundles): SyncResult
    {
        return $this->session(function (PiHoleSession $s) use ($blocklistBundles): SyncResult {
            [$managed, $foreign] = $this->lists($s);
            $desired = [];
            foreach ($blocklistBundles as $list) {
                $desired[$list['url']] = '[MagicDNS:'.$list['id'].'] '.$list['name'];
            }

            $changes = 0;
            $warnings = [];
            foreach (array_diff_key($managed, $desired) as $address => $list) {
                $s->json('DELETE', self::listPath($address), allowMissing: true);
                $changes++;
            }

            foreach ($desired as $address => $comment) {
                $current = $managed[$address] ?? null;
                try {
                    if (isset($foreign[$address])) {
                        $warnings[] = __('List :url already exists on the server outside MagicDNS; left as is.', ['url' => $address]);
                    } elseif ($current === null) {
                        $s->json('POST', '/lists?type=block', ['address' => $address, 'comment' => $comment, 'groups' => [], 'enabled' => true]);
                        $changes++;
                    } elseif ($current['comment'] !== $comment || ! $current['enabled']) {
                        $s->json('PUT', self::listPath($address), ['comment' => $comment, 'groups' => $current['groups'], 'enabled' => true]);
                        $changes++;
                    }
                } catch (DriverException $e) {
                    if ($e->retryable) {
                        throw $e;
                    }
                    $warnings[] = __('List ":name" was not applied: :error', ['name' => $comment, 'error' => $e->getMessage()]);
                }
            }

            return SyncResult::applied($changes, $warnings);
        });
    }

    /**
     * Targeted policies → groups `magicdns_<id>` + their clients (CIDRs, MACs); rules → domains (exact/regex) in the
     * policy group; global rules → Default + every MagicDNS group (clients of a group leave Default); catch-all policy
     * → Default; lists → the groups of the policies that reference them.
     */
    public function syncFilterPolicies(array $policies): SyncResult
    {
        $plan = FilterPolicyPlan::from($policies['policies'], $policies['default_block_mode']);

        return $this->session(function (PiHoleSession $s) use ($plan, $policies): SyncResult {
            $warnings = $plan->warnings;
            [$changes, $groupIds] = $this->syncGroups($s, $plan);
            $all = [self::DEFAULT_GROUP, ...array_values($groupIds)];

            $clients = [];
            $domains = [];
            $lists = [];
            foreach ($policies['global_rules'] as $rule) {
                self::addDomain($domains, $rule, $all);
            }
            foreach ($plan->targeted as $target) {
                if ($target['client_ids'] !== []) {
                    $warnings[] = __('Policy ":name": Client IDs are not supported by :engine; ignored.', ['name' => $target['name'], 'engine' => self::ENGINE]);
                }
                $group = $groupIds[self::groupName($target['policy'])] ?? null;
                if ($group === null) {
                    continue; // only Client IDs: no group
                }
                foreach ([...$target['cidrs'], ...$target['macs']] as $client) {
                    $clients[$client] = ['groups' => [$group], 'comment' => self::MARK.' '.$target['name']];
                }
                foreach ((array) ($target['policy']['rules'] ?? []) as $rule) {
                    self::addDomain($domains, $rule, [$group]);
                }
                foreach ((array) ($target['policy']['blocklist_ids'] ?? []) as $id) {
                    $lists[$id][] = $group;
                }
            }
            if ($plan->catchAll !== null) {
                foreach ((array) ($plan->catchAll['rules'] ?? []) as $rule) {
                    self::addDomain($domains, $rule, [self::DEFAULT_GROUP]);
                }
                foreach ((array) ($plan->catchAll['blocklist_ids'] ?? []) as $id) {
                    $lists[$id][] = self::DEFAULT_GROUP;
                }
            }

            [$clientChanges, $clientWarnings] = $this->syncClients($s, $clients);
            [$domainChanges, $domainWarnings] = $this->syncDomains($s, $domains);
            $changes += $clientChanges + $domainChanges + $this->syncListGroups($s, $lists) + $this->deleteStaleGroups($s, $groupIds);
            // After every database write: for a moment after gravity swaps its database, reads are stale.
            $this->gravityIfNeeded($s);
            // Last: a config change may restart FTL.
            [$modeChanges, $modeWarnings] = $this->syncBlockingMode($s, $policies['default_block_mode']);

            return SyncResult::applied($changes + $modeChanges, [...$warnings, ...$clientWarnings, ...$domainWarnings, ...$modeWarnings]);
        });
    }

    /**
     * Safe Search needs CNAME rewrites per client, which Pi-hole cannot do.
     */
    public function syncCustomRewrites(array $rewrites): SyncResult
    {
        return SyncResult::applied(0, $rewrites === [] ? [] : [__('Safe Search is not supported by :engine; ignored.', ['engine' => self::ENGINE])]);
    }

    /**
     * MagicDNS rule → Pi-hole domain key `type|kind|domain` (wildcards become regex).
     *
     * @param  array{action: string, type: string, pattern: string}  $rule
     * @return array{type: string, kind: string, domain: string}
     */
    public static function domain(array $rule): array
    {
        $pattern = LocalRecords::name($rule['pattern']);
        [$kind, $domain] = match ($rule['type']) {
            'exact' => ['exact', $pattern],
            'regex' => ['regex', $rule['pattern']],
            // `*.d` = subdomains only; `d` = the domain and its subdomains. Names are LDH + `_`: only dots need escaping.
            default => str_starts_with($pattern, '*.')
                ? ['regex', '\.'.str_replace('.', '\.', substr($pattern, 2)).'$']
                : ['regex', '(^|\.)'.str_replace('.', '\.', $pattern).'$'],
        };

        return ['type' => $rule['action'] === 'allow' ? 'allow' : 'deny', 'kind' => $kind, 'domain' => $domain];
    }

    /**
     * `GET /api/queries` from the cursor's time (`<unix time>|<last id>`), keeping ids above the last one read.
     * shortcut: FTL answers newest first, so over $limit new queries in one poll the oldest are skipped (the docs/16
     * C15 cap); FTL returns no answer RDATAs, only the CNAME target.
     */
    public function fetchQueryLogs(?string $cursor, int $limit = 1000): QueryLogPage
    {
        [$from, $lastId] = $cursor === null ? [null, 0] : [(float) explode('|', $cursor)[0], (int) (explode('|', $cursor)[1] ?? 0)];
        $query = http_build_query(['length' => $limit] + ($from === null ? [] : ['from' => (int) floor($from)]));
        $queries = (array) ($this->session(fn (PiHoleSession $s): array => $s->json('GET', '/queries?'.$query))['queries'] ?? []);

        $rows = [];
        $next = $cursor;
        foreach (array_reverse(array_values(array_filter($queries, 'is_array'))) as $q) {
            if ((int) ($q['id'] ?? 0) <= $lastId) {
                continue;
            }
            $rows[] = self::queryLog($q);
            $next = sprintf('%.6F|%d', (float) ($q['time'] ?? 0), (int) $q['id']);
        }

        return new QueryLogPage($rows, $next);
    }

    /**
     * @param  array<array-key, mixed>  $q
     * @return array{logged_at: string, client_ip: string|null, qname: string, qtype: string, rcode: string, protocol: string, source: string, latency_us: int, matched_rule: string|null, answers: list<string>, ede_code: int|null}
     */
    public static function queryLog(array $q): array
    {
        $reply = strtoupper((string) ($q['reply']['type'] ?? ''));
        $client = (string) ($q['client']['ip'] ?? '');
        $ede = $q['ede']['code'] ?? null;
        $cname = $q['cname'] ?? null;
        $at = CarbonImmutable::createFromFormat('U.u', sprintf('%.6F', (float) ($q['time'] ?? 0)), 'UTC');

        return [
            'logged_at' => ($at === null ? CarbonImmutable::now('UTC') : $at)->format('Y-m-d\TH:i:s.u\Z'),
            'client_ip' => filter_var($client, FILTER_VALIDATE_IP) !== false ? $client : null,
            'qname' => LocalRecords::name((string) ($q['domain'] ?? '')).'.',
            'qtype' => strtoupper((string) ($q['type'] ?? '')),
            'rcode' => in_array($reply, ['NXDOMAIN', 'SERVFAIL', 'REFUSED', 'NOTIMP'], true) ? $reply : 'NOERROR',
            'protocol' => 'udp',
            'source' => self::SOURCES[strtoupper((string) ($q['status'] ?? ''))] ?? 'upstream',
            'latency_us' => (int) round((float) ($q['reply']['time'] ?? 0) * 1_000_000),
            'matched_rule' => is_numeric($q['list_id'] ?? null) ? 'pihole:list:'.(int) $q['list_id'] : null,
            'answers' => is_string($cname) && $cname !== '' ? [LocalRecords::name($cname).'.'] : [],
            'ede_code' => is_int($ede) && $ede >= 0 ? $ede : null,
        ];
    }

    /**
     * @template T
     *
     * @param  Closure(PiHoleSession): T  $work
     * @return T
     */
    private function session(Closure $work): mixed
    {
        $session = new PiHoleSession($this->connection);

        try {
            return $work($session);
        } finally {
            $session->close();
        }
    }

    /**
     * One PATCH for both arrays: every dnsmasq config change restarts FTL (which also drops its cache).
     */
    private function convergeLocalDns(PiHoleSession $s, LocalRecords $local): int
    {
        $hosts = array_values(array_map('strval', (array) ($s->json('GET', '/config/dns/hosts')['config']['dns']['hosts'] ?? [])));
        $cnames = array_values(array_map('strval', (array) ($s->json('GET', '/config/dns/cnameRecords')['config']['dns']['cnameRecords'] ?? [])));

        // Managed host line = exactly "IP name" with the name in the zone; lines with several names stay untouched.
        $ownedHost = function (string $line) use ($local): bool {
            $parts = preg_split('/\s+/', trim($line)) ?: [];

            return count($parts) === 2 && $local->owns($parts[1]);
        };
        $wantedHosts = [];
        $wantedCnames = [];
        foreach ($local->entries as $entry) {
            if ($entry['type'] === 'CNAME') {
                $wantedCnames[] = "{$entry['name']},{$entry['content']},{$entry['ttl']}";
            } else {
                $wantedHosts[] = "{$entry['content']} {$entry['name']}";
            }
        }

        $newHosts = [...array_values(array_filter($hosts, fn (string $h): bool => ! $ownedHost($h))), ...array_values(array_unique($wantedHosts))];
        $newCnames = [...array_values(array_filter($cnames, fn (string $c): bool => ! $local->owns(explode(',', $c)[0]))), ...array_values(array_unique($wantedCnames))];

        $patch = [];
        $changes = 0;
        foreach (['hosts' => [$hosts, $newHosts], 'cnameRecords' => [$cnames, $newCnames]] as $key => [$old, $new]) {
            $diff = count(array_diff($new, $old)) + count(array_diff($old, $new));
            if ($diff > 0) {
                $patch[$key] = $new;
                $changes += $diff;
            }
        }

        if ($patch !== []) {
            $s->json('PATCH', '/config', ['config' => ['dns' => $patch]]);
        }

        return $changes;
    }

    /**
     * @return array{int, array<string, int>} changes, name → id of every desired MagicDNS group
     */
    private function syncGroups(PiHoleSession $s, FilterPolicyPlan $plan): array
    {
        $current = self::groups($s);
        $wanted = [];
        $changes = 0;
        foreach ($plan->targeted as $target) {
            if ($target['cidrs'] === [] && $target['macs'] === []) {
                continue;
            }
            $name = self::groupName($target['policy']);
            $comment = self::MARK.' '.$target['name'];
            $group = $current[$name] ?? null;
            $wanted[$name] = true;

            if ($group === null) {
                $s->json('POST', '/groups', ['name' => $name, 'comment' => $comment, 'enabled' => true]);
                $changes++;
            } elseif ($group['comment'] !== $comment || ! $group['enabled']) {
                $s->json('PUT', '/groups/'.rawurlencode($name), ['name' => $name, 'comment' => $comment, 'enabled' => true]);
                $changes++;
            }
        }

        // Ids from a fresh read: right after gravity, POST answers without the created row.
        $ids = array_map(fn (array $g): int => (int) $g['id'], array_intersect_key($changes > 0 ? self::groups($s) : $current, $wanted));

        return [$changes, $ids];
    }

    /**
     * @return array<string, array<string, mixed>> name → group
     */
    private static function groups(PiHoleSession $s): array
    {
        $groups = [];
        foreach ((array) ($s->json('GET', '/groups')['groups'] ?? []) as $group) {
            $groups[(string) $group['name']] = (array) $group;
        }

        return $groups;
    }

    /**
     * MagicDNS groups no longer in the plan (deleting a group drops its assignments).
     *
     * @param  array<string, int>  $groupIds
     */
    private function deleteStaleGroups(PiHoleSession $s, array $groupIds): int
    {
        $changes = 0;
        foreach ((array) ($s->json('GET', '/groups')['groups'] ?? []) as $group) {
            $name = (string) $group['name'];
            if (str_starts_with($name, self::GROUP_PREFIX) && ! isset($groupIds[$name])) {
                $s->json('DELETE', '/groups/'.rawurlencode($name), allowMissing: true);
                $changes++;
            }
        }

        return $changes;
    }

    /**
     * @param  array<string, array{groups: list<int>, comment: string}>  $desired  lowercase client → assignment
     * @return array{int, list<string>} changes, warnings
     */
    private function syncClients(PiHoleSession $s, array $desired): array
    {
        $warnings = [];
        $managed = [];
        $foreign = [];
        foreach ((array) ($s->json('GET', '/clients')['clients'] ?? []) as $client) {
            // Pi-hole keys clients case-sensitively: keep its spelling for the URL.
            $key = strtolower((string) $client['client']);
            if (str_starts_with((string) $client['comment'], self::MARK)) {
                $managed[$key] = $client;
            } else {
                $foreign[$key] = true;
            }
        }

        $changes = 0;
        foreach (array_diff_key($managed, $desired) as $client) {
            $s->json('DELETE', '/clients/'.rawurlencode((string) $client['client']), allowMissing: true);
            $changes++;
        }

        foreach ($desired as $key => $wanted) {
            $current = $managed[$key] ?? null;
            if (isset($foreign[$key])) {
                $warnings[] = __(':target is already configured on the server outside MagicDNS; left as is.', ['target' => $key]);
            } elseif ($current === null) {
                $s->json('POST', '/clients', ['client' => $key, ...$wanted]);
                $changes++;
            } elseif ($current['comment'] !== $wanted['comment'] || self::ints($current['groups']) !== self::ints($wanted['groups'])) {
                $s->json('PUT', '/clients/'.rawurlencode((string) $current['client']), $wanted);
                $changes++;
            }
        }

        return [$changes, $warnings];
    }

    /**
     * @param  array<string, array{type: string, kind: string, domain: string, groups: list<int>}>  $desired
     * @return array{int, list<string>} changes, warnings
     */
    private function syncDomains(PiHoleSession $s, array $desired): array
    {
        $warnings = [];
        $managed = [];
        $foreign = [];
        foreach ((array) ($s->json('GET', '/domains')['domains'] ?? []) as $domain) {
            $key = "{$domain['type']}|{$domain['kind']}|{$domain['domain']}";
            if (str_starts_with((string) $domain['comment'], self::MARK)) {
                $managed[$key] = $domain;
            } else {
                $foreign[$key] = true;
            }
        }

        $changes = 0;
        foreach (array_diff_key($managed, $desired) as $domain) {
            $s->json('DELETE', self::domainPath($domain), allowMissing: true);
            $changes++;
        }

        foreach ($desired as $key => $wanted) {
            $current = $managed[$key] ?? null;
            $body = ['comment' => self::MARK, 'groups' => $wanted['groups'], 'enabled' => true];
            try {
                if (isset($foreign[$key])) {
                    $warnings[] = __('Rule ":pattern" already exists on the server outside MagicDNS; left as is.', ['pattern' => $wanted['domain']]);
                } elseif ($current === null) {
                    $s->json('POST', "/domains/{$wanted['type']}/{$wanted['kind']}", ['domain' => $wanted['domain'], ...$body]);
                    $changes++;
                } elseif (self::ints($current['groups']) !== self::ints($wanted['groups']) || ! $current['enabled']) {
                    $s->json('PUT', self::domainPath($wanted), $body);
                    $changes++;
                }
            } catch (DriverException $e) {
                if ($e->retryable) {
                    throw $e;
                }
                // e.g. a regex Pi-hole's engine rejects.
                $warnings[] = __('Rule ":pattern" was not applied: :error', ['pattern' => $wanted['domain'], 'error' => $e->getMessage()]);
            }
        }

        return [$changes, $warnings];
    }

    /**
     * @param  array<string, list<int>>  $groupsByList  MagicDNS blocklist id → groups
     */
    private function syncListGroups(PiHoleSession $s, array $groupsByList): int
    {
        $changes = 0;
        foreach ($this->lists($s)[0] as $address => $list) {
            preg_match('/^\[MagicDNS:([^\]]+)\]/', (string) $list['comment'], $id);
            $groups = self::ints($groupsByList[$id[1] ?? ''] ?? []);
            if (self::ints($list['groups']) !== $groups) {
                $s->json('PUT', self::listPath($address), ['comment' => $list['comment'], 'groups' => $groups, 'enabled' => (bool) $list['enabled']]);
                $changes++;
            }
        }

        return $changes;
    }

    /**
     * Gravity downloads the lists; needed only while a MagicDNS list was never downloaded (removals and group changes
     * apply at once). Its answer streams the log until it is done, which takes a while for big lists.
     */
    private function gravityIfNeeded(PiHoleSession $s): void
    {
        if (array_filter($this->lists($s)[0], fn (array $l): bool => (int) ($l['date_updated'] ?? 0) === 0) !== []) {
            $s->json('POST', '/action/gravity', timeout: 300);
        }
    }

    /**
     * A read-only app session (webserver.api.app_sudo off) cannot change it: warning, not failure.
     *
     * @return array{int, list<string>} changes, warnings
     */
    private function syncBlockingMode(PiHoleSession $s, string $defaultBlockMode): array
    {
        $mode = self::BLOCK_MODES[$defaultBlockMode] ?? null;
        if ($mode === null) {
            return [0, [__('Block mode ":mode" has no server-wide equivalent on :engine; left unchanged.', ['mode' => $defaultBlockMode, 'engine' => self::ENGINE])]];
        }
        if (($s->json('GET', '/config/dns/blocking')['config']['dns']['blocking']['mode'] ?? null) === $mode) {
            return [0, []];
        }

        try {
            $s->json('PATCH', '/config', ['config' => ['dns' => ['blocking' => ['mode' => $mode]]]]);
        } catch (DriverException $e) {
            if ($e->retryable) {
                throw $e;
            }

            return [0, [__('Block mode not changed: :error', ['error' => $e->getMessage()])]];
        }

        return [1, []];
    }

    /**
     * Block lists split into managed (comment `[MagicDNS…`) and foreign, keyed by address.
     *
     * @return array{0: array<string, array<string, mixed>>, 1: array<string, true>}
     */
    private function lists(PiHoleSession $s): array
    {
        $managed = [];
        $foreign = [];
        foreach ((array) ($s->json('GET', '/lists?type=block')['lists'] ?? []) as $list) {
            if (($list['type'] ?? 'block') !== 'block') {
                continue;
            }
            if (str_starts_with((string) $list['comment'], '[MagicDNS')) {
                $managed[(string) $list['address']] = $list;
            } else {
                $foreign[(string) $list['address']] = true;
            }
        }

        return [$managed, $foreign];
    }

    /**
     * @param  array<string, array{type: string, kind: string, domain: string, groups: list<int>}>  $domains
     * @param  array{action: string, type: string, pattern: string}  $rule
     * @param  list<int>  $groups
     */
    private static function addDomain(array &$domains, array $rule, array $groups): void
    {
        $domain = self::domain($rule);
        $key = "{$domain['type']}|{$domain['kind']}|{$domain['domain']}";
        $domains[$key] = [...$domain, 'groups' => self::ints([...($domains[$key]['groups'] ?? []), ...$groups])];
    }

    /**
     * @param  array<string, mixed>  $policy
     */
    private static function groupName(array $policy): string
    {
        return self::GROUP_PREFIX.strtolower((string) $policy['id']);
    }

    /**
     * @param  array<string, mixed>  $domain
     */
    private static function domainPath(array $domain): string
    {
        return "/domains/{$domain['type']}/{$domain['kind']}/".rawurlencode((string) $domain['domain']);
    }

    private static function listPath(string $address): string
    {
        return '/lists/'.rawurlencode($address).'?type=block';
    }

    /**
     * @return list<int>
     */
    private static function ints(mixed $values): array
    {
        $ints = array_values(array_unique(array_map('intval', (array) $values)));
        sort($ints);

        return $ints;
    }

    /**
     * Core version ("v6.6"), the one users see in the Pi-hole footer.
     *
     * @param  array<string, mixed>  $info
     */
    private static function version(array $info): ?string
    {
        $version = $info['version']['core']['local']['version'] ?? null;

        return is_string($version) ? $version : null;
    }
}
