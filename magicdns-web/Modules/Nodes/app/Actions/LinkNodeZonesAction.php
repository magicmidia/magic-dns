<?php

declare(strict_types=1);

namespace Modules\Nodes\Actions;

use App\Models\User;
use Illuminate\Support\Facades\DB;
use Illuminate\Validation\ValidationException;
use Modules\Core\Enums\Permission;
use Modules\Drivers\Support\DriverConnection;
use Modules\Drivers\Support\DriverManager;
use Modules\Nodes\Enums\SyncStatus;
use Modules\Nodes\Jobs\DeleteZoneFromDriverJob;
use Modules\Nodes\Jobs\PushZoneToDriverJob;
use Modules\Nodes\Models\Node;
use Modules\Nodes\Models\NodeZoneSync;
use Modules\Nodes\Support\NodeDriver;
use Modules\Nodes\Support\ZoneLookup;
use Modules\Zones\Support\ZoneTargets;

/**
 * Sets the zones linked to an external managed node (docs/13 §2): new links are pushed, removed links are deleted
 * from the server. Zone ids must already be resolved inside the user's zones.view scope (ZoneLookup::resolve); each
 * link added or removed needs zones.manage on its zone (linking writes to the zone — BIND secondary transfer grants —
 * and ships it to an external server). Links to zones the user cannot see stay untouched (their list never has them).
 */
final readonly class LinkNodeZonesAction
{
    public function __construct(private NodeDriver $nodeDriver, private DriverManager $drivers) {}

    /**
     * @param  list<string>  $zoneIds
     *
     * @throws ValidationException
     */
    public function handle(Node $node, array $zoneIds, User $user): void
    {
        if (! $node->isExternal()) {
            throw ValidationException::withMessages(['zones' => __('Native nodes receive every zone through the gateway.')]);
        }
        if ($node->sync_mode !== DriverConnection::MANAGED) {
            throw ValidationException::withMessages(['zones' => __('Only managed nodes can have linked zones.')]);
        }

        $zoneIds = array_values(array_unique(array_map('strtolower', $zoneIds)));
        // shortcut: reads Zones' table directly for name/type (no Zones read contract yet), like the Topology page.
        $zones = DB::table('zones')->leftJoin('views', 'views.id', '=', 'zones.view_id')->whereIn('zones.id', $zoneIds)
            ->get(['zones.id', 'zones.name', 'zones.type', 'views.name as view_name'])->keyBy('id');
        $driver = $this->nodeDriver->for($node);
        // docs/16 C2: a zone restricted to clusters is linked only to nodes of those clusters.
        $deliverable = DB::table('zones')->whereIn('zones.id', $zoneIds)->tap(fn ($q) => ZoneTargets::forCluster($q, $node->cluster_id))->pluck('id')->all();

        $errors = [];
        foreach ($zoneIds as $i => $id) {
            $zone = $zones->get($id);
            if ($zone === null) {
                $errors["zones.{$i}"] = __('Unknown zone.');
            } elseif ($zone->view_name !== null && $zone->view_name !== 'default') {
                // External engines have no split-horizon here (docs/14 §1): only default-view zones are linked.
                $errors["zones.{$i}"] = __('Zone :zone belongs to view :view; only default-view zones can be linked to external nodes.', ['zone' => $zone->name, 'view' => $zone->view_name]);
            } elseif (! in_array($id, $deliverable, true)) {
                $errors["zones.{$i}"] = __('Zone :zone is restricted to clusters this node is not in.', ['zone' => $zone->name]);
            } elseif (! $this->drivers->supportsZoneType($driver, (string) $zone->type)) {
                $errors["zones.{$i}"] = __('Zone :zone (:type) cannot be linked to a :driver node.', ['zone' => $zone->name, 'type' => $zone->type, 'driver' => $node->driver_type]);
            }
        }
        if ($errors !== []) {
            throw ValidationException::withMessages($errors);
        }

        $current = $node->zoneSyncs()->pluck('zone_id')->all();
        $added = array_values(array_diff($zoneIds, $current));
        $removed = ZoneLookup::within($user, array_values(array_diff($current, $zoneIds)), Permission::ZonesView);

        $manageable = ZoneLookup::within($user, [...$added, ...$removed], Permission::ZonesManage);
        foreach (array_diff($added, $manageable) as $id) {
            $errors['zones.'.array_search($id, $zoneIds, true)] = __('You need permission to manage zone :zone to link it.', ['zone' => (string) $zones->get($id)?->name]);
        }
        if (array_diff($removed, $manageable) !== []) {
            $errors['zones'] = __('You need permission to manage a zone to unlink it.');
        }
        if ($errors !== []) {
            throw ValidationException::withMessages($errors);
        }

        // shortcut: same direct read for the names of unlinked zones (the delete job needs them).
        $removedZones = DB::table('zones')->whereIn('id', $removed)->get(['id', 'name', 'type']);

        DB::transaction(function () use ($node, $added, $removed): void {
            foreach ($added as $zoneId) {
                NodeZoneSync::query()->create(['node_id' => $node->id, 'zone_id' => $zoneId, 'status' => SyncStatus::Pending, 'synced_serial' => 0]);
            }
            $node->zoneSyncs()->whereIn('zone_id', $removed)->delete();
        });

        foreach ($added as $zoneId) {
            PushZoneToDriverJob::dispatch($node->id, $zoneId);
        }
        foreach ($removedZones as $zone) {
            DeleteZoneFromDriverJob::dispatch($node->id, (string) $zone->name, (string) $zone->type);
        }

        if ($added !== [] || $removed !== []) {
            activity()->performedOn($node)->withProperties(['linked' => $added, 'unlinked' => $removed])->log('zone links changed');
        }
    }
}
