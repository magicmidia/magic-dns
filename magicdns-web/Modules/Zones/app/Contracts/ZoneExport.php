<?php

declare(strict_types=1);

namespace Modules\Zones\Contracts;

/**
 * Zones as BIND zone files, for other modules (backups, docs/16 C25).
 */
interface ZoneExport
{
    /**
     * Every native/master zone, one file each, keyed by a relative path `<view>/<zone>zone`.
     *
     * @return iterable<string, string>
     */
    public function bindFiles(): iterable;
}
