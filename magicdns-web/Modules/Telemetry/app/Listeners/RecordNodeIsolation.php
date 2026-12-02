<?php

declare(strict_types=1);

namespace Modules\Telemetry\Listeners;

use Modules\Nodes\Events\NodeIsolatedEvent;
use Modules\Telemetry\Enums\IncidentEventType;
use Modules\Telemetry\Models\Incident;
use Modules\Telemetry\States\Acknowledged;
use Modules\Telemetry\States\Open;

/**
 * docs/16 C5: "Nó isolado: <motivo>" on the timeline of every unresolved incident of the node.
 */
final class RecordNodeIsolation
{
    public function handle(NodeIsolatedEvent $event): void
    {
        $message = $event->reason === null ? __('Node isolated.') : __('Node isolated: :reason', ['reason' => $event->reason]);

        Incident::query()->where('node_id', $event->nodeId)->whereState('status', [Open::class, Acknowledged::class])
            ->each(fn (Incident $incident) => $incident->record(IncidentEventType::Action, $message, $event->userId));
    }
}
