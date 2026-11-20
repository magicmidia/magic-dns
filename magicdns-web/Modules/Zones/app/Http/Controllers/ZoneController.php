<?php

declare(strict_types=1);

namespace Modules\Zones\Http\Controllers;

use Illuminate\Http\RedirectResponse;
use Illuminate\Http\Request;
use Inertia\Inertia;
use Inertia\Response;
use Modules\Core\Enums\Permission;
use Modules\Core\Settings\GeneralSettings;
use Modules\Zones\Actions\CreateZoneAction;
use Modules\Zones\Actions\DeleteZoneAction;
use Modules\Zones\Actions\UpdateZoneDestinationsAction;
use Modules\Zones\Actions\UpdateZoneSoaAction;
use Modules\Zones\Data\SoaData;
use Modules\Zones\Data\ZoneData;
use Modules\Zones\Enums\RecordType;
use Modules\Zones\Models\Record;
use Modules\Zones\Models\Zone;

final class ZoneController
{
    public function index(Request $request): Response
    {
        $search = trim((string) $request->query('search', ''));

        $zones = Zone::query()
            ->withCount('records')
            ->when($search !== '', fn ($q) => $q->where('name', 'ilike', '%'.$search.'%'))
            ->orderBy('name')
            ->paginate(50)
            ->withQueryString()
            ->through(fn (Zone $zone): array => [
                'id' => $zone->id,
                'name' => $zone->name,
                'type' => $zone->type->value,
                'serial' => $zone->serial,
                'records_count' => $zone->records_count,
                'dnssec' => $zone->dnssec_enabled,
                'updated_at' => $zone->updated_at?->toIso8601String(),
            ]);

        return Inertia::render('Zones::Index', [
            'zones' => $zones,
            'filters' => ['search' => $search],
            'can' => ['manage' => $request->user()?->can(Permission::ZonesManage->value) ?? false],
        ]);
    }

    public function store(ZoneData $data, CreateZoneAction $create, Request $request): RedirectResponse
    {
        $zone = $create->handle($data, $request->user()?->getKey());

        return to_route('zones.show', $zone)->with('success', __('Zone created.'));
    }

    public function show(Zone $zone, Request $request): Response
    {
        // shortcut: whole record list in one prop; switch to virtual scroll + pagination past ~500 rows (Onda 10).
        $records = $zone->records()->orderBy('name')->orderBy('type')->get()
            ->map(fn (Record $r): array => [
                'id' => $r->id,
                'name' => $r->name,
                'type' => $r->type->value,
                'content' => $r->content,
                'ttl' => $r->ttl,
                'priority' => $r->priority,
                'disabled' => $r->disabled,
                'comment' => $r->comment,
            ]);

        return Inertia::render('Zones::Show', [
            'zone' => [
                'id' => $zone->id,
                'name' => $zone->name,
                'type' => $zone->type->value,
                'serial' => $zone->serial,
                'soa_primary_ns' => $zone->soa_primary_ns,
                'soa_admin_email' => $zone->soa_admin_email,
                'soa_refresh' => $zone->soa_refresh,
                'soa_retry' => $zone->soa_retry,
                'soa_expire' => $zone->soa_expire,
                'soa_minimum' => $zone->soa_minimum,
                'forwarders' => $zone->destinations(),
            ],
            'records' => $records,
            'recordTypes' => array_column(RecordType::cases(), 'value'),
            'defaultTtl' => app(GeneralSettings::class)->default_ttl,
            'revisions' => $zone->revisions()->latest('serial')->limit(10)->get(['id', 'serial', 'diff_summary', 'created_at']),
            'can' => [
                'manageRecords' => $request->user()?->can(Permission::RecordsManage->value) ?? false,
                'manageZone' => $request->user()?->can(Permission::ZonesManage->value) ?? false,
            ],
        ]);
    }

    public function updateSoa(Zone $zone, SoaData $data, UpdateZoneSoaAction $update, Request $request): RedirectResponse
    {
        $update->handle($zone, $data, $request->user()?->getKey());

        return back()->with('success', __('SOA updated.'));
    }

    /**
     * Body key follows the zone type: `forwarders` (forward) or `masters` (stub).
     */
    public function updateDestinations(Zone $zone, UpdateZoneDestinationsAction $update, Request $request): RedirectResponse
    {
        $update->handle($zone, $request->input($zone->type->destinationsColumn() ?? 'forwarders'), $request->user()?->getKey());

        return back()->with('success', __('Destinations updated.'));
    }

    public function destroy(Zone $zone, DeleteZoneAction $delete): RedirectResponse
    {
        $delete->handle($zone);

        return to_route('zones.index')->with('success', __('Zone deleted.'));
    }
}
