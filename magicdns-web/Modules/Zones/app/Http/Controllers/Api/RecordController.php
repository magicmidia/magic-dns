<?php

declare(strict_types=1);

namespace Modules\Zones\Http\Controllers\Api;

use Illuminate\Http\Request;
use Illuminate\Http\Resources\Json\AnonymousResourceCollection;
use Illuminate\Http\Response;
use Modules\Core\Settings\GeneralSettings;
use Modules\Zones\Actions\DeleteRecordAction;
use Modules\Zones\Actions\UpsertRecordAction;
use Modules\Zones\Data\RecordData;
use Modules\Zones\Http\Resources\RecordResource;
use Modules\Zones\Models\Record;
use Modules\Zones\Models\Zone;
use Spatie\QueryBuilder\AllowedFilter;
use Spatie\QueryBuilder\QueryBuilder;

/**
 * Public API v1 records (docs/08). Validation (RfcRecordValidator) and publishing come from UpsertRecordAction.
 */
final class RecordController
{
    public function index(Zone $zone): AnonymousResourceCollection
    {
        $records = QueryBuilder::for($zone->records())
            ->allowedFilters(AllowedFilter::exact('type'), 'name')
            ->orderBy('name')
            ->orderBy('type')
            ->get();

        return RecordResource::collection($records);
    }

    public function store(Zone $zone, Request $request, UpsertRecordAction $upsert): RecordResource
    {
        // A freshly created model makes the resource answer 201.
        return RecordResource::make($upsert->handle($zone, $this->data($request), actorId: $request->user()?->getKey()));
    }

    public function update(Zone $zone, Record $record, Request $request, UpsertRecordAction $upsert): RecordResource
    {
        return RecordResource::make($upsert->handle($zone, $this->data($request), $record, $request->user()?->getKey()));
    }

    public function destroy(Zone $zone, Record $record, DeleteRecordAction $delete, Request $request): Response
    {
        $delete->handle($record, $request->user()?->getKey());

        return response()->noContent();
    }

    private function data(Request $request): RecordData
    {
        // ttl is optional in the API: same configured default the UI form pre-fills.
        $request->mergeIfMissing(['ttl' => app(GeneralSettings::class)->default_ttl]);

        return RecordData::from($request);
    }
}
