<?php

declare(strict_types=1);

namespace Modules\Drivers\Contracts;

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
     * @param  array{default_block_mode: string, global_rules: list<array{action: string, type: string, pattern: string}>, policies: list<array<string, mixed>>}  $policies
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
}
