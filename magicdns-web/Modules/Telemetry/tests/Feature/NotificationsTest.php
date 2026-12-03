<?php

declare(strict_types=1);

use Illuminate\Http\Client\Request;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\Facades\Mail;
use Modules\Core\Enums\Role;
use Modules\Telemetry\Actions\NotifyIncidentAction;
use Modules\Telemetry\Mail\IncidentNotificationMail;
use Modules\Telemetry\Models\Incident;
use Modules\Telemetry\Models\NotificationChannel;
use Modules\Telemetry\Settings\TelemetrySettings;

beforeEach(function () {
    Http::preventStrayRequests();
});

function notifiedIncident(string $severity = 'crit'): Incident
{
    return Incident::query()->create([
        'severity' => $severity, 'category' => 'heartbeat_lost', 'title' => 'Heartbeat lost: ns1', 'fingerprint' => 'heartbeat_lost:x', 'last_seen_at' => now(),
    ]);
}

/**
 * @param  array<string, string>  $config
 */
function notificationChannel(string $type, array $config, string $minSeverity = 'warn'): NotificationChannel
{
    return NotificationChannel::query()->create(['name' => $type, 'type' => $type, 'config' => $config, 'min_severity' => $minSeverity, 'enabled' => true]);
}

it('sends each channel type its own payload and records the deliveries on the timeline', function () {
    Http::fake();
    Mail::fake();
    $incident = notifiedIncident('warn');
    notificationChannel('webhook', ['url' => 'https://hooks.example.test/magicdns', 'secret' => 'a-very-long-shared-secret']);
    notificationChannel('slack', ['url' => 'https://hooks.slack.com/services/T/B/X']);
    notificationChannel('discord', ['url' => 'https://discord.com/api/webhooks/1/abc']);
    notificationChannel('telegram', ['bot_token' => '123456:'.str_repeat('A', 35), 'chat_id' => '-100123']);
    notificationChannel('pagerduty', ['routing_key' => str_repeat('a', 32)]);
    notificationChannel('email', ['to' => 'noc@example.com']);
    // Below its minimum severity: skipped.
    notificationChannel('slack', ['url' => 'https://hooks.slack.com/services/T/B/Y'], minSeverity: 'crit');

    app(NotifyIncidentAction::class)->handle($incident, 'opened');
    app(NotifyIncidentAction::class)->handle(tap($incident)->update(['status' => 'resolved']), 'resolved');

    Http::assertSent(function (Request $request) use ($incident): bool {
        if ($request->url() !== 'https://hooks.example.test/magicdns') {
            return false;
        }
        $body = $request->body();

        return $request->header('X-MagicDNS-Signature')[0] === 'sha256='.hash_hmac('sha256', $body, 'a-very-long-shared-secret')
            && $request['event'] === 'opened'
            && $request['incident']['id'] === $incident->id
            && $request['incident']['severity'] === 'warn'
            && array_keys($request['incident']) === ['id', 'severity', 'category', 'title', 'status', 'node', 'zone', 'created_at', 'url'];
    });
    Http::assertSent(fn (Request $r) => $r->url() === 'https://hooks.slack.com/services/T/B/X' && str_contains($r['text'], '[WARN] Heartbeat lost: ns1'));
    Http::assertSent(fn (Request $r) => str_starts_with($r->url(), 'https://discord.com/') && str_contains($r['content'], 'Heartbeat lost'));
    Http::assertSent(fn (Request $r) => $r->url() === 'https://api.telegram.org/bot123456:'.str_repeat('A', 35).'/sendMessage' && $r['chat_id'] === '-100123');
    Http::assertSent(fn (Request $r) => $r->url() === 'https://events.pagerduty.com/v2/enqueue' && $r['event_action'] === 'trigger'
        && $r['dedup_key'] === $incident->id && $r['payload']['severity'] === 'warning');
    Http::assertSent(fn (Request $r) => $r->url() === 'https://events.pagerduty.com/v2/enqueue' && $r['event_action'] === 'resolve');
    Mail::assertSent(IncidentNotificationMail::class, 2);
    Http::assertNotSent(fn (Request $r) => $r->url() === 'https://hooks.slack.com/services/T/B/Y');
    expect($incident->events()->where('type', 'notified')->count())->toBe(12);
});

it('records notify_failed after the last attempt', function () {
    Http::fake(['*' => Http::response('nope', 500)]);
    $incident = notifiedIncident();
    notificationChannel('slack', ['url' => 'https://hooks.slack.com/services/T/B/X']);

    // Sync queue: every attempt runs inline; the last one rethrows after failed().
    try {
        app(NotifyIncidentAction::class)->handle($incident, 'opened');
    } catch (RuntimeException) {
    }

    expect($incident->events()->where('type', 'notify_failed')->value('message'))->toContain('HTTP 500');
});

it('validates channel config at the boundary, keeps secrets on update and guards webhooks against SSRF', function () {
    tap(app(TelemetrySettings::class), fn (TelemetrySettings $s) => $s->allow_internal_destinations = false)->save();
    $this->actingAs(userWithRole(Role::Admin));

    $this->post('/alerting/channels', ['name' => 'Bad', 'type' => 'webhook', 'min_severity' => 'warn', 'enabled' => true,
        'config' => ['url' => 'http://127.0.0.1:6379/', 'secret' => 'a-very-long-shared-secret']])->assertSessionHasErrors('config.url');
    $this->post('/alerting/channels', ['name' => 'Bad', 'type' => 'slack', 'min_severity' => 'warn', 'enabled' => true,
        'config' => ['url' => 'https://evil.example/hooks.slack.com/']])->assertSessionHasErrors('config.url');
    $this->post('/alerting/channels', ['name' => 'Bad', 'type' => 'pagerduty', 'min_severity' => 'warn', 'enabled' => true,
        'config' => ['routing_key' => 'short']])->assertSessionHasErrors('config.routing_key');

    $this->post('/alerting/channels', ['name' => 'Ops', 'type' => 'telegram', 'min_severity' => 'info', 'enabled' => true,
        'config' => ['bot_token' => '123456:'.str_repeat('B', 35), 'chat_id' => '@magicdns_ops']])->assertSessionHasNoErrors();
    $channel = NotificationChannel::query()->sole();
    $this->put("/alerting/channels/{$channel->id}", ['name' => 'Ops 2', 'min_severity' => 'warn', 'enabled' => true,
        'config' => ['bot_token' => '', 'chat_id' => '@magicdns_ops']])->assertSessionHasNoErrors();

    expect($channel->fresh()->config['bot_token'])->toBe('123456:'.str_repeat('B', 35))
        ->and($channel->fresh()->name)->toBe('Ops 2');

    // The page never sends secrets back.
    $this->get('/alerting')->assertInertia(fn ($page) => $page->component('Telemetry::Alerting', false)
        ->where('channels.0.config', ['chat_id' => '@magicdns_ops'])
        ->where('channels.0.secrets_set', ['bot_token']));

    Http::fake(['api.telegram.org/*' => Http::response(['ok' => true])]);
    $this->post("/alerting/channels/{$channel->id}/test")->assertSessionHasNoErrors();
    Http::assertSentCount(1);

    // Operators manage incidents but not channels.
    $this->actingAs(userWithRole(Role::Operator))->get('/alerting')->assertForbidden();
});
