<?php

declare(strict_types=1);

namespace Modules\Zones\Http\Controllers;

use Illuminate\Http\RedirectResponse;
use Illuminate\Http\Request;
use Inertia\Inertia;
use Modules\Zones\Actions\DeleteRecordAction;
use Modules\Zones\Actions\UpsertRecordAction;
use Modules\Zones\Data\RecordData;
use Modules\Zones\Models\Record;
use Modules\Zones\Models\Zone;

final class RecordController
{
    public function store(Zone $zone, RecordData $data, UpsertRecordAction $upsert, Request $request): RedirectResponse
    {
        $warnings = [];
        $upsert->handle($zone, $data, actorId: $request->user()?->getKey(), warnings: $warnings);

        return self::saved($warnings);
    }

    public function update(Zone $zone, Record $record, RecordData $data, UpsertRecordAction $upsert, Request $request): RedirectResponse
    {
        $warnings = [];
        $upsert->handle($zone, $data, $record, $request->user()?->getKey(), $warnings);

        return self::saved($warnings);
    }

    /**
     * @param  list<string>  $warnings  e.g. no reverse zone for "create PTR" (docs/14 §3)
     */
    private static function saved(array $warnings): RedirectResponse
    {
        if ($warnings !== []) {
            Inertia::flash('recordWarnings', $warnings);
        }

        return back()->with('success', __('Record saved.'));
    }

    public function destroy(Zone $zone, Record $record, DeleteRecordAction $delete, Request $request): RedirectResponse
    {
        $warnings = [];
        $delete->handle($record, $request->user()?->getKey(), $warnings, $request->boolean('publish_now'));
        if ($warnings !== []) {
            Inertia::flash('recordWarnings', $warnings);
        }

        return back()->with('success', __('Record deleted.'));
    }
}
