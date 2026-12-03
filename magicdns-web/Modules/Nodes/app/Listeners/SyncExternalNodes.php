<?php

declare(strict_types=1);

namespace Modules\Nodes\Listeners;

use Illuminate\Support\Collection;
use Modules\Drivers\Support\DriverConnection;
use Modules\Drivers\Support\DriverManager;
use Modules\Filtering\Events\FilterBundlePublishedEvent;
use Modules\Nodes\Jobs\DeleteZoneFromDriverJob;
use Modules\Nodes\Jobs\PushZoneToDriverJob;
use Modules\Nodes\Jobs\SyncFiltersToDriverJob;
use Modules\Nodes\Models\Node;
use Modules\Nodes\Models\NodeZoneSync;
use Modules\Nodes\Support\NodeDriver;
use Modules\Zones\Events\ZoneDeletingEvent;
use Modules\Zones\Events\ZoneUpdatedEvent;

/**
 * Write path to external managed nodes (docs/02 §3.2, docs/13 §2): only zones linked in node_zone_sync. Native nodes
 * keep receiving everything through the gateway (NotifyGatewayOfZoneChange).
 */
final readonly class SyncExternalNodes
{
    public function __construct(private DriverManager $drivers) {}

    public function zoneUpdated(ZoneUpdatedEvent $event): void
    {
        $this->managedLinks($event->zoneId)->each(fn (string $nodeId) => PushZoneToDriverJob::dispatch($nodeId, $event->zoneId));
    }

    public function zoneDeleting(ZoneDeletingEvent $event): void
    {
        $this->managedLinks($event->zoneId)->each(fn (string $nodeId) => DeleteZoneFromDriverJob::dispatch($nodeId, $event->name, $event->type));
    }

    public function filterBundlePublished(FilterBundlePublishedEvent $event): void
    {
        // The node's own connection: some engines filter only with credentials set (RPZ of BIND9/Recursor, docs/16 C8).
        Node::query()->external()->where('sync_mode', DriverConnection::MANAGED)->get()
            ->filter(fn (Node $node): bool => $this->drivers->available($node->driver_type)
                && $this->drivers->for(NodeDriver::connection($node))->capabilities()->filtering())
            ->each(fn (Node $node) => SyncFiltersToDriverJob::dispatch($node->id));
    }

    /**
     * @return Collection<int, string> node ids
     */
    private function managedLinks(string $zoneId): Collection
    {
        return NodeZoneSync::query()
            ->join('nodes', 'nodes.id', '=', 'node_zone_sync.node_id')
            ->where('node_zone_sync.zone_id', $zoneId)
            ->where('nodes.driver_type', '<>', DriverManager::NATIVE)
            ->where('nodes.sync_mode', DriverConnection::MANAGED)
            ->pluck('node_zone_sync.node_id');
    }
}
