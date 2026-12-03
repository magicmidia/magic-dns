<?php

declare(strict_types=1);

namespace Modules\Telemetry\Jobs;

use Illuminate\Contracts\Queue\ShouldQueue;
use Illuminate\Foundation\Queue\Queueable;
use Modules\Telemetry\Models\Webhook;
use Modules\Telemetry\Support\Webhooks\Webhooks;
use RuntimeException;
use Throwable;

/**
 * One webhook delivery (docs/16 C30), retried with exponential backoff up to the webhook's `retries`.
 */
final class DeliverWebhookJob implements ShouldQueue
{
    use Queueable;

    public int $tries;

    /**
     * @param  array{id: string, event: string, at: string, title: string, data: array<string, mixed>}  $payload
     */
    public function __construct(public string $webhookId, public array $payload)
    {
        $this->tries = 1 + (int) (Webhook::query()->whereKey($webhookId)->value('retries') ?? 0);
    }

    /**
     * @return list<int>
     */
    public function backoff(): array
    {
        return [10, 30, 90, 270, 810];
    }

    public function handle(): void
    {
        $webhook = Webhook::query()->find($this->webhookId);
        if ($webhook === null || ! $webhook->active) {
            return;
        }
        try {
            $status = Webhooks::send($webhook, $this->payload)->status();
        } catch (Throwable) {
            $status = 0;
        }
        $webhook->forceFill(['last_status' => $status, 'last_delivery_at' => now()])->saveQuietly();
        if ($status < 200 || $status >= 300) {
            throw new RuntimeException("Webhook {$webhook->id} answered {$status}");
        }
    }
}
