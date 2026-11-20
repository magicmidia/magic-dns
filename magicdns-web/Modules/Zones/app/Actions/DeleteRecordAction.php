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

    public function handle(Record $record, ?string $actorId = null): void
    {
        DB::transaction(function () use ($record, $actorId): void {
            $zone = $record->zone;
            $this->reversePtr->remove($record, $actorId);
            $record->delete();
            $this->publish->handle($zone, $actorId);
        });
    }
}
