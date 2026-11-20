<?php

declare(strict_types=1);

namespace Modules\Zones\Actions;

use Illuminate\Support\Facades\DB;
use Modules\Zones\Models\Record;
use Modules\Zones\Support\ReversePtr;

/**
 * Deleting an A/AAAA also deletes the PTR it created (docs/14 §3).
 */
final readonly class DeleteRecordAction
{
    public function __construct(private PublishZoneAction $publish, private ReversePtr $reversePtr) {}

    /**
     * @param  list<string>  $warnings  the PTR stays (unlinked) when the actor may not manage the reverse zone
     *
     * @param-out list<string> $warnings
     */
    public function handle(Record $record, ?string $actorId = null, array &$warnings = []): void
    {
        DB::transaction(function () use ($record, $actorId, &$warnings): void {
            $zone = $record->zone;
            if (($warning = $this->reversePtr->remove($record, $actorId)) !== null) {
                $warnings[] = $warning;
            }
            $record->delete();
            $this->publish->handle($zone, $actorId);
        });
    }
}
