<?php

declare(strict_types=1);

namespace Modules\Zones\Http\Controllers;

use Illuminate\Http\RedirectResponse;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\DB;
use Illuminate\Validation\Rule;
use Illuminate\Validation\ValidationException;
use Inertia\Inertia;
use Inertia\Response;
use Modules\Core\Contracts\ExternalZoneDs;
use Modules\Core\Enums\Permission;
use Modules\Core\Http\Controllers\PreferencesController;
use Modules\Core\Settings\GeneralSettings;
use Modules\Core\Settings\SecuritySettings;
use Modules\Zones\Actions\CreateTsigKeyAction;
use Modules\Zones\Actions\CreateZoneAction;
use Modules\Zones\Actions\DeleteZoneAction;
use Modules\Zones\Actions\PublishPendingChangesAction;
use Modules\Zones\Actions\UpdateZoneAction;
use Modules\Zones\Actions\UpdateZoneDestinationsAction;
use Modules\Zones\Actions\UpdateZoneSoaAction;
use Modules\Zones\Data\SoaData;
use Modules\Zones\Data\ZoneData;
use Modules\Zones\Enums\RecordType;
use Modules\Zones\Enums\TsigAlgorithm;
use Modules\Zones\Enums\ZoneType;
use Modules\Zones\Models\DnssecKey;
use Modules\Zones\Models\Record;
use Modules\Zones\Models\RecordTemplate;
use Modules\Zones\Models\TsigKey;
use Modules\Zones\Models\Zone;
use Modules\Zones\Settings\DnssecSettings;
use Modules\Zones\Settings\ZoneDefaultsSettings;

final class ZoneController
{
    public function index(Request $request): Response
    {
        $search = trim((string) $request->query('search', ''));
        $view = trim((string) $request->query('view', ''));
        $type = trim((string) $request->query('type', ''));
        $class = in_array($request->query('class'), ['external', 'internal', 'reverse'], true) ? (string) $request->query('class') : '';

        $zones = Zone::query()
            ->visibleTo($request->user())
            ->listed()
            ->with('view')
            ->withCount('records')
            ->when($type !== '', fn ($q) => $q->ofType($type))
            ->when($search !== '', fn ($q) => $q->whereRaw('LOWER(name) LIKE ?', ['%'.mb_strtolower($search).'%']))
            ->when($view !== '', fn ($q) => $q->where('view_id', $view))
            ->when($class !== '', fn ($q) => $q->ofClass($class))
            ->orderBy('name')
            ->paginate(PreferencesController::rowsPerPage($request->user()))
            ->withQueryString()
            ->through(fn (Zone $zone): array => [
                'id' => $zone->id,
                'name' => $zone->name,
                'type' => $zone->type->value,
                'view' => $zone->view->name,
                'serial' => $zone->serial,
                'records_count' => $zone->records_count,
                'dnssec' => $zone->dnssec_enabled,
                'transfer_enabled' => $zone->transferEnabled(),
                'zone_class' => $zone->zoneClass(),
                'publish_mode' => $zone->publish_mode,
                'critical' => $zone->critical,
                'updated_at' => $zone->updated_at?->toIso8601String(),
            ]);
        $sync = self::syncSummary(array_column($zones->items(), 'id'));
        $zones->through(fn (array $zone): array => [...$zone, 'sync' => $sync[$zone['id']] ?? ['synced' => 0, 'total' => 0, 'lagging' => []]]);

        return Inertia::render('Zones::Index', [
            'zones' => $zones,
            'filters' => ['search' => $search, 'view' => $view, 'type' => $type, 'class' => $class],
            // docs/16 C34 tabs: zone count per class (visible zones).
            'classCounts' => Zone::classCounts($request->user()),
            'tsigKeys' => TsigKey::query()->orderBy('name')->get(['id', 'name', 'algorithm']),
            'views' => ViewController::ordered()->get(['id', 'name']),
            'clusters' => self::clusterOptions(),
            // docs/16 C26/C34: create form choices (template, publication mode, visibility).
            'templates' => RecordTemplate::query()->orderBy('name')->get(['id', 'name', 'description']),
            'zoneDefaults' => ['two_step_publish' => app(ZoneDefaultsSettings::class)->two_step_publish, 'sign_new_zones' => app(DnssecSettings::class)->sign_new_zones],
            'can' => ['manage' => $request->user()?->can('create', Zone::class) ?? false],
        ]);
    }

    /**
     * `N/M nós` of the zone list (docs/16 C2/D8): sync rows exist only for target nodes (UpdateZoneClustersAction
     * drops the others, heartbeats skip them), so total = target nodes that reported or were linked.
     *
     * @param  list<string>  $zoneIds
     * @return array<string, array{synced: int, total: int, lagging: list<string>}>
     */
    public static function syncSummary(array $zoneIds): array
    {
        // shortcut: reads Nodes' tables directly (no Nodes read contract yet), like the Topology page.
        $rows = DB::table('node_zone_sync')
            ->join('nodes', 'nodes.id', '=', 'node_zone_sync.node_id')
            ->join('zones', 'zones.id', '=', 'node_zone_sync.zone_id')
            ->whereIn('node_zone_sync.zone_id', $zoneIds)
            ->orderBy('nodes.name')
            ->get(['node_zone_sync.zone_id', 'nodes.name', 'node_zone_sync.synced_serial', 'zones.serial']);

        return $rows->groupBy('zone_id')->map(function ($group): array {
            $lagging = $group->filter(fn (object $r): bool => (int) $r->synced_serial !== (int) $r->serial)->pluck('name')->values()->all();

            return ['synced' => $group->count() - count($lagging), 'total' => $group->count(), 'lagging' => $lagging];
        })->all();
    }

    /**
     * Cluster choices of the zone forms ([] binding = every cluster, docs/16 C2).
     *
     * @return list<array{id: string, name: string}>
     */
    public static function clusterOptions(): array
    {
        // shortcut: reads Nodes' clusters table directly (no Nodes read contract yet).
        return DB::table('clusters')->orderBy('name')->get(['id', 'name'])
            ->map(fn (object $c): array => ['id' => (string) $c->id, 'name' => (string) $c->name])->values()->all();
    }

    /**
     * `tsig_key` may be an object `{name, algorithm?}` (zone form, D10): the key is created with the zone (same
     * transaction) and its secret is flashed once as `tsigSecret`.
     */
    public function store(Request $request, CreateZoneAction $create, CreateTsigKeyAction $createKey): RedirectResponse
    {
        $newKey = is_array($request->input('tsig_key')) ? $request->validate([
            'tsig_key.name' => ['required', 'string', 'max:253'],
            'tsig_key.algorithm' => ['sometimes', 'string', Rule::enum(TsigAlgorithm::class)],
        ])['tsig_key'] : null;

        [$zone, $secret] = DB::transaction(function () use ($request, $create, $createKey, $newKey): array {
            $key = null;
            if ($newKey !== null) {
                try {
                    $key = $createKey->handle($newKey['name'], TsigAlgorithm::tryFrom($newKey['algorithm'] ?? '') ?? TsigAlgorithm::HmacSha256);
                } catch (ValidationException $e) {
                    throw ValidationException::withMessages(collect($e->errors())->mapWithKeys(fn (array $m, string $k): array => ["tsig_key.{$k}" => $m])->all());
                }
            }
            $data = ZoneData::validateAndCreate($key === null ? $request->all() : [...$request->all(), 'tsig_key' => $key['key']->id]);

            return [$create->handle($data, $request->user()?->getKey()), $key];
        });
        if ($secret !== null) {
            Inertia::flash('tsigSecret', ['name' => $secret['key']->name, 'algorithm' => $secret['key']->algorithm->value, 'secret' => $secret['secret']]);
        }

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
                'transfer_enabled' => $zone->transferEnabled(),
                'cluster_ids' => $zone->clusterIds(),
                'in_catalog' => $zone->in_catalog,
                // docs/16 C34
                'zone_class' => $zone->zoneClass(),
                'visibility' => $zone->visibility,
                'publish_mode' => $zone->publish_mode,
                'critical' => $zone->critical,
                'record_template_id' => $zone->record_template_id,
            ],
            'clusters' => self::clusterOptions(),
            // docs/16 C34: pending drafts (manual zones) and the open change request (critical zones).
            'publication' => ZonePublicationController::state($zone, app(PublishPendingChangesAction::class)),
            // docs/16 C3 / D13: RFC 2136 grants of native zones and the general switch.
            'updateGrants' => $zone->type === ZoneType::Native ? ZoneUpdateGrantController::grants($zone) : [],
            'dynamicUpdateEnabled' => app(SecuritySettings::class)->dynamic_update_enabled,
            'dnssec' => [
                // docs/16 C35: per-zone policy, DS SHA-384, key storage and EPP submission.
                ...ZoneDnssecController::state($zone),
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
                    'storage' => $k->storage,
                ]),
            ],
            'tsigKeys' => TsigKey::query()->orderBy('name')->get(['id', 'name']),
            // M-REG "Replicação": target nodes on the published serial and the last NOTIFY sent (zone_transfers, B12).
            'replication' => [
                ...(self::syncSummary([$zone->id])[$zone->id] ?? ['synced' => 0, 'total' => 0, 'lagging' => []]),
                'last_notify' => DB::table('zone_transfers')->where('zone_id', $zone->id)->where('kind', 'notify')
                    ->orderByDesc('created_at')->first(['peer', 'status', 'to_serial', 'created_at']),
                'can_sync' => $user?->can(Permission::NodesManage->value) ?? false,
            ],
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

    /**
     * `PUT zones/{zone}` (docs/16 C16): SOA, destinations, clusters and catalog membership in one revision.
     */
    public function update(Zone $zone, Request $request, UpdateZoneAction $update): RedirectResponse
    {
        $update->handle($zone, UpdateZoneAction::input($request), $request->user());

        return back()->with('success', __('Zone updated.'));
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
