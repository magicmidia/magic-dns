<?php

declare(strict_types=1);

namespace Modules\Zones\Jobs;

use Illuminate\Contracts\Queue\ShouldBeUnique;
use Illuminate\Contracts\Queue\ShouldQueue;
use Illuminate\Foundation\Queue\Queueable;
use Illuminate\Support\Facades\DB;
use Modules\Zones\Actions\MaintainDnssecKeysAction;
use Modules\Zones\Actions\PublishZoneAction;
use Modules\Zones\Models\Zone;

/**
 * Hourly: ZSK rollover steps, and re-signing (a new revision without record changes) of every signed zone whose
 * latest revision is older than its policy's re-sign point (at most RESIGN_DAYS), so an isolated node keeps valid
 * signatures for at least resign_before_days.
 */
final class MaintainDnssecJob implements ShouldBeUnique, ShouldQueue
{
    use Queueable;

    public const RESIGN_DAYS = 3;

    public int $tries = 3;

    public function handle(MaintainDnssecKeysAction $maintain, PublishZoneAction $publish): void
    {
        Zone::query()->where('dnssec_enabled', true)->orderBy('id')->each(function (Zone $zone) use ($maintain, $publish): void {
            // One broken zone must not stop the others from being re-signed (signatures expire in 14 days).
            try {
                DB::transaction(function () use ($zone, $maintain, $publish): void {
                    $zone = Zone::query()->lockForUpdate()->findOrFail($zone->id);
                    $stale = ! $zone->revisions()->where('created_at', '>', now()->subDays(self::resignAfterDays($zone)))->exists();

                    if ($maintain->handle($zone) || $stale) {
                        $publish->handle($zone);
                    }
                });
            } catch (\Throwable $e) {
                report($e);
            }
        });
    }

    /** Re-sign point of the zone's policy (validity − resign_before), never later than RESIGN_DAYS. */
    public static function resignAfterDays(Zone $zone): int
    {
        return max(1, min(self::RESIGN_DAYS, $zone->dnssec_signature_validity_days - $zone->dnssec_resign_before_days));
    }
}
