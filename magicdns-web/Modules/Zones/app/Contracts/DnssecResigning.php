<?php

declare(strict_types=1);

namespace Modules\Zones\Contracts;

/**
 * Re-signing state of the signed zones for the `dnssec_resign_late` detector (docs/16 C11), owned by Zones.
 */
interface DnssecResigning
{
    /**
     * Signed zones whose latest revision is older than their re-sign point plus $graceDays. The re-sign point is
     * the zone policy's signature validity − resign_before_days (MaintainDnssecJob re-signs no later than that).
     *
     * @return list<array{id: string, name: string, days: int}> days = the threshold that was passed
     */
    public function late(int $graceDays): array;
}
