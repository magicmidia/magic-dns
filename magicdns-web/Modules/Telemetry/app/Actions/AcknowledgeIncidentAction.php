<?php

declare(strict_types=1);

namespace Modules\Telemetry\Actions;

use Modules\Telemetry\Enums\IncidentEventType;
use Modules\Telemetry\Models\Incident;
use Modules\Telemetry\States\Acknowledged;

/**
 * ACK stops escalation; the incident stays active until resolved. 409 unless open.
 */
final class AcknowledgeIncidentAction
{
    public function handle(Incident $incident, string $userId): Incident
    {
        abort_unless($incident->status->canTransitionTo(Acknowledged::class), 409, __('Invalid state transition.'));

        $incident->ack_by = $userId;
        $incident->ack_at = now();
        $incident->status->transitionTo(Acknowledged::class);
        $incident->record(IncidentEventType::Acked, null, $userId);

        return $incident;
    }
}
