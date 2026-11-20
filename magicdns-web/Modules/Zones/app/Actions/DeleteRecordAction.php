<?php

declare(strict_types=1);

namespace Modules\Zones\Actions;

use Illuminate\Support\Facades\DB;
use Modules\Zones\Models\Record;

final readonly class DeleteRecordAction
{
    public function __construct(private PublishZoneAction $publish) {}

    public function handle(Record $record, ?string $actorId = null): void
    {
        DB::transaction(function () use ($record, $actorId): void {
            $zone = $record->zone;
            $record->delete();
            $this->publish->handle($zone, $actorId);
        });
    }
}
