<?php

declare(strict_types=1);

namespace Modules\Zones\Support;

use Illuminate\Support\Carbon;
use Modules\Zones\Contracts\DnssecResigning;
use Modules\Zones\Jobs\MaintainDnssecJob;
use Modules\Zones\Models\Zone;

final class ZoneDnssecResigning implements DnssecResigning
{
    public function late(int $graceDays): array
    {
        return Zone::query()->where('dnssec_enabled', true)->withMax('revisions', 'created_at')->orderBy('name')
            ->get(['id', 'name', 'dnssec_signature_validity_days', 'dnssec_resign_before_days'])
            ->map(function (Zone $z) use ($graceDays): ?array {
                $days = max($z->dnssec_signature_validity_days - $z->dnssec_resign_before_days, MaintainDnssecJob::RESIGN_DAYS) + $graceDays;
                $latest = $z->getAttribute('revisions_max_created_at');

                return $latest === null || Carbon::parse((string) $latest)->lt(now()->subDays($days))
                    ? ['id' => $z->id, 'name' => $z->name, 'days' => $days]
                    : null;
            })->filter()->values()->all();
    }
}
