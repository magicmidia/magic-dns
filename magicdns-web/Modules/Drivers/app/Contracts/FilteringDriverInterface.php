<?php

declare(strict_types=1);

namespace Modules\Drivers\Contracts;

use Modules\Drivers\Data\QueryLogPage;
use Modules\Drivers\Data\SyncResult;
use Modules\Drivers\Support\DriverException;

/**
 * Engines that receive the filter bundle (docs/10 §3) on every new revision (SyncFiltersToDriverJob calls the three
 * methods in this order). Each call replaces what MagicDNS manages on the server and preserves the rest.
 */
interface FilteringDriverInterface extends DnsEngineDriverInterface
{
    /**
     * Blocklists referenced by enabled policies.
     *
     * @param  list<array{id: string, name: string, url: string, sha256: string, entries: int}>  $blocklistBundles
     *
     * @throws DriverException
     */
    public function syncBlocklists(array $blocklistBundles): SyncResult;

    /**
     * The bundle without `blocklists`: default_block_mode, global_rules and policies (cidrs, macs, client_ids,
     * blocklist_ids, rules, rewrites, schedule...).
     *
     * @param  array{default_block_mode: string, global_rules: list<array{action: string, type: string, pattern: string}>, policies: list<array<string, mixed>>, revision?: int, rpz_export?: array{zone: string, tsig: array{name: string, algorithm: string, secret: string}, allow: list<string>, also_notify: list<string>}|null}  $policies  `revision` and `rpz_export` (docs/16 C8): what RPZ consumers need
     *
     * @throws DriverException
     */
    public function syncFilterPolicies(array $policies): SyncResult;

    /**
     * Safe Search rewrites of the policies, flattened without duplicates.
     *
     * @param  list<array{domain: string, target: string}>  $rewrites
     *
     * @throws DriverException
     */
    public function syncCustomRewrites(array $rewrites): SyncResult;

    /**
     * Query logs newer than $cursor (capability `query_logs`), at most $limit rows; engines without it return an
     * empty page with the same cursor.
     *
     * @throws DriverException
     */
    public function fetchQueryLogs(?string $cursor, int $limit = 1000): QueryLogPage;
}
