<?php

declare(strict_types=1);

namespace Modules\Nodes\Actions;

use Illuminate\Support\Facades\DB;
use Illuminate\Validation\ValidationException;
use Modules\Drivers\Support\DriverConnection;
use Modules\Drivers\Support\DriverManager;
use Modules\Nodes\Enums\SyncStatus;
use Modules\Nodes\Jobs\DeleteZoneFromDriverJob;
use Modules\Nodes\Jobs\PushZoneToDriverJob;
use Modules\Nodes\Models\Node;
use Modules\Nodes\Models\NodeZoneSync;
use Modules\Nodes\Support\NodeDriver;

/**
 * Sets the zones linked to an external managed node (docs/13 §2): new links are pushed, removed links are deleted
 * from the server. Zone ids must already be checked against the user's zone scope by the caller.
 */
final readonly class LinkNodeZonesAction
{
    public function __construct(private NodeDriver $nodeDriver, private DriverManager $drivers) {}

    /**
     * @param  list<string>  $zoneIds
     *
     * @throws ValidationException
     */
    public function handle(Node $node, array $zoneIds): void
    {
        if (! $node->isExternal()) {
            throw ValidationException::withMessages(['zones' => __('Native nodes receive every zone through the gateway.')]);
        }
        if ($node->sync_mode !== DriverConnection::MANAGED) {
            throw ValidationException::withMessages(['zones' => __('Only managed nodes can have linked zones.')]);
        }

        $zoneIds = array_values(array_unique(array_map('strtolower', $zoneIds)));
        // shortcut: reads Zones' table directly for name/type (no Zones read contract yet), like the Topology page.
        $zones = DB::table('zones')->whereIn('id', $zoneIds)->get(['id', 'name', 'type'])->keyBy('id');
        $driver = $this->nodeDriver->for($node);

        $errors = [];
        foreach ($zoneIds as $i => $id) {
            $zone = $zones->get($id);
            if ($zone === null) {
                $errors["zones.{$i}"] = __('Unknown zone.');
            } elseif (! $this->drivers->supportsZoneType($driver, (string) $zone->type)) {
                $errors["zones.{$i}"] = __('Zone :zone (:type) cannot be linked to a :driver node.', ['zone' => $zone->name, 'type' => $zone->type, 'driver' => $node->driver_type]);
            }
        }
        if ($errors !== []) {
            throw ValidationException::withMessages($errors);
        }

        $current = $node->zoneSyncs()->pluck('zone_id')->all();
        $added = array_diff($zoneIds, $current);
        $removed = array_diff($current, $zoneIds);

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
            activity()->performedOn($node)->withProperties(['linked' => array_values($added), 'unlinked' => array_values($removed)])->log('zone links changed');
        }
    }
}
