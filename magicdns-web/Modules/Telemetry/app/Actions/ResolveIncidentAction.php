<?php

declare(strict_types=1);

namespace Modules\Telemetry\Actions;

use Modules\Telemetry\Enums\IncidentEventType;
use Modules\Telemetry\Models\Incident;
use Modules\Telemetry\States\Resolved;

/**
 * Manual (user + optional note) or automatic resolution (detectors). Notifies the channels. 409 when already resolved.
 */
final readonly class ResolveIncidentAction
{
    public function __construct(private NotifyIncidentAction $notify) {}

    public function handle(Incident $incident, ?string $userId, ?string $note, bool $auto = false): Incident
    {
        abort_unless($incident->status->canTransitionTo(Resolved::class), 409, __('Invalid state transition.'));

        $incident->resolved_at = now();
        $incident->status->transitionTo(Resolved::class);

        $note = $note === null || trim($note) === '' ? null : trim($note);
        $incident->record($auto ? IncidentEventType::AutoResolved : IncidentEventType::Resolved,
            $note ?? ($auto ? __('Condition cleared.') : null), $userId);
        $this->notify->handle($incident, 'resolved');

        return $incident;
    }
}
