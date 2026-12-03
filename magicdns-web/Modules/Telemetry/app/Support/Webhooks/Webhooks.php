<?php

declare(strict_types=1);

namespace Modules\Telemetry\Support\Webhooks;

use Illuminate\Http\Client\Response;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\Str;
use Modules\Telemetry\Jobs\DeliverWebhookJob;
use Modules\Telemetry\Models\Incident;
use Modules\Telemetry\Models\Webhook;
use Modules\Telemetry\Support\Destinations;
use Modules\Telemetry\Support\IncidentPayload;

/**
 * Outgoing webhooks (docs/16 C30): fan-out of an event to the active webhooks subscribed to it, and the signed POST.
 */
final class Webhooks
{
    /** Incident categories that raise a webhook event when opened. */
    private const array INCIDENT_EVENTS = [
        'heartbeat_lost' => 'node_down',
        'sync_failed' => 'replication_failed',
        'driver_sync' => 'replication_failed',
        'tls_cert_expiring' => 'expiring',
        'dnssec_key_expiring' => 'expiring',
        'tsig_rotation_due' => 'expiring',
    ];

    /**
     * @param  array<string, mixed>  $data
     */
    public static function dispatch(string $event, string $title, array $data): void
    {
        $payload = ['id' => strtolower((string) Str::ulid()), 'event' => $event, 'at' => now()->toIso8601ZuluString(), 'title' => $title, 'data' => $data];
        Webhook::query()->where('active', true)->get()
            ->filter(fn (Webhook $w): bool => in_array($event, $w->events, true))
            ->each(fn (Webhook $w) => DeliverWebhookJob::dispatch($w->id, $payload)->afterCommit());
    }

    public static function incidentOpened(Incident $incident): void
    {
        $event = self::INCIDENT_EVENTS[$incident->category->value] ?? null;
        if ($event !== null) {
            self::dispatch($event, $incident->title, IncidentPayload::from($incident));
        }
    }

    /**
     * One POST; the body is signed (HMAC-SHA256 of the raw body) when the webhook has a secret.
     *
     * @param  array{id: string, event: string, at: string, title: string, data: array<string, mixed>}  $payload
     */
    public static function send(Webhook $webhook, array $payload): Response
    {
        $body = (string) json_encode($webhook->format === 'chat' ? ['text' => '[MagicDNS] '.$payload['title']] : $payload, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
        $headers = ['X-MagicDNS-Event' => $payload['event'], 'X-MagicDNS-Delivery' => $payload['id']];
        if ((string) $webhook->secret !== '') {
            $headers['X-MagicDNS-Signature'] = 'sha256='.hash_hmac('sha256', $body, (string) $webhook->secret);
        }

        return Destinations::pin(Http::timeout($webhook->timeout)->connectTimeout(min(5, $webhook->timeout))->withOptions(['allow_redirects' => false]), $webhook->url)
            ->withHeaders($headers)->withBody($body, 'application/json')->post($webhook->url);
    }

    /**
     * @return array{id: string, event: string, at: string, title: string, data: array<string, mixed>}
     */
    public static function testPayload(): array
    {
        return ['id' => strtolower((string) Str::ulid()), 'event' => 'test', 'at' => now()->toIso8601ZuluString(), 'title' => __('MagicDNS test event'), 'data' => []];
    }
}
