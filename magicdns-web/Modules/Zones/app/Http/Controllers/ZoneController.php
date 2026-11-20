<?php

declare(strict_types=1);

namespace Modules\Zones\Http\Controllers;

use Illuminate\Http\RedirectResponse;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\DB;
use Inertia\Inertia;
use Inertia\Response;
use Modules\Core\Contracts\ExternalZoneDs;
use Modules\Core\Settings\GeneralSettings;
use Modules\Zones\Actions\CreateZoneAction;
use Modules\Zones\Actions\DeleteZoneAction;
use Modules\Zones\Actions\UpdateZoneDestinationsAction;
use Modules\Zones\Actions\UpdateZoneSoaAction;
use Modules\Zones\Data\SoaData;
use Modules\Zones\Data\ZoneData;
use Modules\Zones\Enums\RecordType;
use Modules\Zones\Enums\ZoneType;
use Modules\Zones\Models\DnssecKey;
use Modules\Zones\Models\Record;
use Modules\Zones\Models\TsigKey;
use Modules\Zones\Models\Zone;

final class ZoneController
{
    public function index(Request $request): Response
    {
        $search = trim((string) $request->query('search', ''));
        $view = trim((string) $request->query('view', ''));

        $zones = Zone::query()
            ->visibleTo($request->user())
            ->with('view')
            ->withCount('records')
            ->when($search !== '', fn ($q) => $q->where('name', 'ilike', '%'.$search.'%'))
            ->when($view !== '', fn ($q) => $q->where('view_id', $view))
            ->orderBy('name')
            ->paginate(50)
            ->withQueryString()
            ->through(fn (Zone $zone): array => [
                'id' => $zone->id,
                'name' => $zone->name,
                'type' => $zone->type->value,
                'view' => $zone->view->name,
                'serial' => $zone->serial,
                'records_count' => $zone->records_count,
                'dnssec' => $zone->dnssec_enabled,
                'updated_at' => $zone->updated_at?->toIso8601String(),
            ]);

        return Inertia::render('Zones::Index', [
            'zones' => $zones,
            'filters' => ['search' => $search, 'view' => $view],
            'views' => ViewController::ordered()->get(['id', 'name']),
            'can' => ['manage' => $request->user()?->can('create', Zone::class) ?? false],
        ]);
    }

    public function store(ZoneData $data, CreateZoneAction $create, Request $request): RedirectResponse
    {
        $zone = $create->handle($data, $request->user()?->getKey());

        return to_route('zones.show', $zone)->with('success', __('Zone created.'));
    }

    public function show(Zone $zone, Request $request, ExternalZoneDs $externalDs): Response
    {
        $user = $request->user();
        // shortcut: whole record list in one prop; switch to virtual scroll + pagination past ~500 rows (Onda 10).
        $records = $zone->records()->withExists('ptrRecord')->orderBy('name')->orderBy('type')->get()
            ->map(fn (Record $r): array => [
                'id' => $r->id,
                'name' => $r->name,
                'type' => $r->type->value,
                'content' => $r->content,
                'ttl' => $r->ttl,
                'priority' => $r->priority,
                'disabled' => $r->disabled,
                'comment' => $r->comment,
                'ptr' => (bool) $r->ptr_record_exists,
            ]);

        return Inertia::render('Zones::Show', [
            'zone' => [
                'id' => $zone->id,
                'name' => $zone->name,
                'type' => $zone->type->value,
                'view' => $zone->view->name,
                'serial' => $zone->serial,
                'soa_primary_ns' => $zone->soa_primary_ns,
                'soa_admin_email' => $zone->soa_admin_email,
                'soa_refresh' => $zone->soa_refresh,
                'soa_retry' => $zone->soa_retry,
                'soa_expire' => $zone->soa_expire,
                'soa_minimum' => $zone->soa_minimum,
                'forwarders' => $zone->destinations(),
                'dnssec_enabled' => $zone->dnssec_enabled,
                'dnssec_algorithm' => $zone->dnssec_algorithm->value,
                'dnssec_denial' => $zone->dnssec_denial->value,
                'transfer_allow' => $zone->transfer_allow,
                'also_notify' => $zone->also_notify,
                'transfer_tsig_key_id' => $zone->transfer_tsig_key_id,
                'tsig_key_id' => $zone->tsig_key_id,
            ],
            'dnssec' => [
                'ds' => $zone->dsRecords(),
                // Linked external engines that sign the zone themselves (PowerDNS Auth) publish their own DS.
                'external' => $user === null ? [] : $externalDs->forZone($zone->id, $user),
                'keys' => $zone->dnssecKeys()->orderByDesc('created_at')->limit(20)->get()->map(fn (DnssecKey $k): array => [
                    'id' => $k->id,
                    'role' => $k->role->value,
                    'algorithm' => $k->algorithm->value,
                    'key_tag' => $k->key_tag,
                    'state' => $k->state->value,
                    'published_at' => $k->published_at?->toIso8601String(),
                    'activated_at' => $k->activated_at?->toIso8601String(),
                    'inactive_at' => $k->inactive_at?->toIso8601String(),
                    'retired_at' => $k->retired_at?->toIso8601String(),
                ]),
            ],
            'tsigKeys' => TsigKey::query()->orderBy('name')->get(['id', 'name']),
            // Slave zones: records live on the nodes (AXFR); show the highest serial they report.
            'nodeSerial' => $zone->type === ZoneType::Slave
                ? DB::table('node_zone_sync')->where('zone_id', $zone->id)->max('synced_serial')
                : null,
            'records' => $records,
            'recordTypes' => array_column(RecordType::cases(), 'value'),
            'defaultTtl' => app(GeneralSettings::class)->default_ttl,
            'revisions' => $zone->revisions()->latest('serial')->limit(20)->get(['id', 'serial', 'diff_summary', 'created_at']),
            'can' => [
                'manageRecords' => $request->user()?->can('manageRecords', $zone) ?? false,
                'manageZone' => $request->user()?->can('update', $zone) ?? false,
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

    public function destroy(Zone $zone, DeleteZoneAction $delete, Request $request): RedirectResponse
    {
        $warnings = $delete->handle($zone, $request->user()?->getKey());

        return to_route('zones.index')->with('success', implode(' ', [__('Zone deleted.'), ...$warnings]));
    }
}
