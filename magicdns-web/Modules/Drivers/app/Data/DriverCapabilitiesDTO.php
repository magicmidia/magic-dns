<?php

declare(strict_types=1);

namespace Modules\Drivers\Data;

use Spatie\LaravelData\Data;

/**
 * What an engine can do (docs/13 §1). The UI shows/hides actions by capability, never by driver_type.
 */
class DriverCapabilitiesDTO extends Data
{
    public function __construct(
        public bool $zones = false,
        public bool $dnssec = false,
        public bool $forward_zones = false,
        public bool $import_zones = false,
        public bool $filtering_lists = false,
        public bool $filtering_rules = false,
        public bool $filtering_clients = false,
        public bool $safe_search = false,
        public bool $rewrites = false,
        public bool $health = false,
        public bool $cache_flush = false,
        public bool $query_logs = false,
    ) {}

    /**
     * Receives the filter bundle (SyncFiltersToDriverJob).
     */
    public function filtering(): bool
    {
        return $this->filtering_lists || $this->filtering_rules || $this->filtering_clients || $this->safe_search;
    }
}
