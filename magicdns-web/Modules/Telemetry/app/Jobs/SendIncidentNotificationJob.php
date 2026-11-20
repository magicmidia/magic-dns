<?php

declare(strict_types=1);

namespace Modules\Telemetry\Jobs;

use Illuminate\Contracts\Queue\ShouldQueue;
use Illuminate\Foundation\Queue\Queueable;
use Modules\Telemetry\Actions\SendNotificationAction;
use Modules\Telemetry\Enums\IncidentEventType;
use Modules\Telemetry\Models\Incident;
use Modules\Telemetry\Models\NotificationChannel;
use Modules\Telemetry\Support\IncidentPayload;
use Throwable;

/**
 * One delivery to one channel; each outcome becomes a `notified` / `notify_failed` timeline event.
 */
final class SendIncidentNotificationJob implements ShouldQueue
{
    use Queueable;

    public int $tries = 3;

    /**
     * @param  'opened'|'escalated'|'resolved'  $event
     */
    public function __construct(public string $channelId, public string $incidentId, public string $event) {}

    /**
     * @return list<int>
     */
    public function backoff(): array
    {
        return [30, 120];
    }

    public function handle(SendNotificationAction $send): void
    {
        [$channel, $incident] = $this->load();
        if ($channel === null || $incident === null || ! $channel->enabled) {
            return;
        }

        $send->handle($channel, $this->event, IncidentPayload::from($incident));
        $incident->record(IncidentEventType::Notified, __(':channel (:type): :event', [
            'channel' => $channel->name, 'type' => $channel->type->value, 'event' => IncidentPayload::eventLabel($this->event),
        ]));
    }

    /**
     * After the last attempt.
     */
    public function failed(?Throwable $e): void
    {
        [$channel, $incident] = $this->load();
        $incident?->record(IncidentEventType::NotifyFailed, __(':channel: :error', [
            'channel' => $channel->name ?? $this->channelId, 'error' => $e?->getMessage() ?? __('unknown error'),
        ]));
    }

    /**
     * @return array{0: NotificationChannel|null, 1: Incident|null}
     */
    private function load(): array
    {
        return [NotificationChannel::query()->find($this->channelId), Incident::query()->find($this->incidentId)];
    }
}
