<?php

declare(strict_types=1);

namespace Modules\Zones\Http\Controllers;

use Illuminate\Http\RedirectResponse;
use Illuminate\Http\Request;
use Modules\Zones\Actions\DeleteRecordAction;
use Modules\Zones\Actions\UpsertRecordAction;
use Modules\Zones\Data\RecordData;
use Modules\Zones\Models\Record;
use Modules\Zones\Models\Zone;

final class RecordController
{
    public function store(Zone $zone, RecordData $data, UpsertRecordAction $upsert, Request $request): RedirectResponse
    {
        $upsert->handle($zone, $data, actorId: $request->user()?->getKey());

        return back()->with('success', __('Record saved.'));
    }

    public function update(Zone $zone, Record $record, RecordData $data, UpsertRecordAction $upsert, Request $request): RedirectResponse
    {
        $upsert->handle($zone, $data, $record, $request->user()?->getKey());

        return back()->with('success', __('Record saved.'));
    }

    public function destroy(Zone $zone, Record $record, DeleteRecordAction $delete, Request $request): RedirectResponse
    {
        $delete->handle($record, $request->user()?->getKey());

        return back()->with('success', __('Record deleted.'));
    }
}
