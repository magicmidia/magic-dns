<?php

declare(strict_types=1);

namespace Modules\Telemetry\Actions;

use Illuminate\Http\Client\PendingRequest;
use Illuminate\Http\Client\Response;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\Facades\Log;
use Illuminate\Support\Facades\Mail;
use InvalidArgumentException;
use Modules\Filtering\Support\PublicUrl;
use Modules\Telemetry\Enums\ChannelType;
use Modules\Telemetry\Mail\IncidentNotificationMail;
use Modules\Telemetry\Models\NotificationChannel;
use Modules\Telemetry\Support\IncidentPayload;
use RuntimeException;
use Throwable;

/**
 * Delivers one notification synchronously (docs/11 §6). Throws RuntimeException with a message safe to show
 * (transport details only go to the log: they could map internal hosts).
 *
 * @phpstan-import-type Payload from IncidentPayload
 */
final class SendNotificationAction
{
    public const string PAGERDUTY_URL = 'https://events.pagerduty.com/v2/enqueue';

    /**
     * @param  'opened'|'escalated'|'resolved'|'test'  $event
     * @param  Payload  $incident
     *
     * @throws RuntimeException
     */
    public function handle(NotificationChannel $channel, string $event, array $incident): void
    {
        $config = $channel->config;
        $text = IncidentPayload::text($event, $incident);

        try {
            $response = match ($channel->type) {
                ChannelType::Webhook => $this->webhook($config, $event, $incident),
                ChannelType::Slack => $this->http()->post($config['url'], ['text' => $text]),
                ChannelType::Discord => $this->http()->post($config['url'], ['content' => $text]),
                // Adaptive Card message: accepted by Teams incoming webhooks and Workflows ("when a webhook request is received").
                ChannelType::Teams => $this->http()->post($config['url'], ['type' => 'message', 'attachments' => [[
                    'contentType' => 'application/vnd.microsoft.card.adaptive',
                    'content' => ['$schema' => 'http://adaptivecards.io/schemas/adaptive-card.json', 'type' => 'AdaptiveCard', 'version' => '1.4', 'body' => [
                        ['type' => 'TextBlock', 'text' => $incident['title'], 'weight' => 'Bolder', 'wrap' => true,
                            'color' => match ($incident['severity']) {
                                'crit' => 'Attention', 'warn' => 'Warning', default => 'Default'
                            }],
                        ['type' => 'TextBlock', 'text' => $text, 'wrap' => true],
                    ], 'actions' => [['type' => 'Action.OpenUrl', 'title' => 'MagicDNS', 'url' => $incident['url']]]],
                ]]]),
                ChannelType::Telegram => $this->http()->post('https://api.telegram.org/bot'.$config['bot_token'].'/sendMessage', [
                    'chat_id' => $config['chat_id'], 'text' => $text, 'disable_web_page_preview' => true,
                ]),
                ChannelType::Pagerduty => $this->http()->post(self::PAGERDUTY_URL, [
                    'routing_key' => $config['routing_key'],
                    'event_action' => $event === 'resolved' ? 'resolve' : 'trigger',
                    'dedup_key' => $incident['id'],
                    'payload' => [
                        'summary' => $incident['title'],
                        'source' => $incident['node'] ?? 'magicdns',
                        'severity' => match ($incident['severity']) {
                            'crit' => 'critical',
                            'warn' => 'warning',
                            default => 'info',
                        },
                        'component' => $incident['zone'],
                        'class' => $incident['category'],
                        'custom_details' => $incident,
                    ],
                    'links' => [['href' => $incident['url'], 'text' => 'MagicDNS Incident Center']],
                ]),
                ChannelType::Email => $this->email($config, $event, $incident),
            };
        } catch (InvalidArgumentException $e) {
            throw new RuntimeException($e->getMessage()); // SSRF guard: already user-facing
        } catch (Throwable $e) {
            // Transport messages embed the URL, and for Telegram/Slack/Discord the URL *is* the secret:
            // log the class only and never chain the original (it would land in failed_jobs).
            Log::warning('incident notification failed', ['channel' => $channel->id, 'error' => $e::class]);

            throw new RuntimeException(__('Delivery failed (network error).'));
        }

        if ($response !== null && ! $response->successful()) {
            Log::warning('incident notification rejected', ['channel' => $channel->id, 'status' => $response->status()]);

            throw new RuntimeException(__('Delivery failed: HTTP :status', ['status' => (string) $response->status()]));
        }
    }

    private function http(): PendingRequest
    {
        return Http::timeout((int) config('telemetry.notifications.timeout_seconds', 10))->connectTimeout(5)->acceptJson()
            ->withOptions(['allow_redirects' => false]);
    }

    /**
     * POST JSON signed with HMAC-SHA256 of the raw body (X-MagicDNS-Signature: sha256=<hex>).
     *
     * @param  array<string, string>  $config
     * @param  Payload  $incident
     */
    private function webhook(array $config, string $event, array $incident): Response
    {
        $body = json_encode(['event' => $event, 'incident' => $incident], JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES);
        $request = $this->http()->withHeaders(['X-MagicDNS-Signature' => 'sha256='.hash_hmac('sha256', $body, $config['secret'])]);

        // SSRF guard: public addresses only and the connection pinned to the checked one (no DNS rebinding).
        if (! config('telemetry.notifications.allow_private_hosts')) {
            $target = self::publicTarget($config['url']);
            $ip = str_contains($target['ip'], ':') ? "[{$target['ip']}]" : $target['ip'];
            $request->withOptions(['curl' => [CURLOPT_RESOLVE => ["{$target['host']}:{$target['port']}:{$ip}"]]]);
        }

        return $request->withBody($body, 'application/json')->post($config['url']);
    }

    /**
     * @return array{host: string, port: int, ip: string}
     *
     * @throws InvalidArgumentException with a user-facing message
     */
    public static function publicTarget(string $url): array
    {
        try {
            return PublicUrl::resolve($url);
        } catch (InvalidArgumentException $e) {
            throw new InvalidArgumentException(__('Webhook URL rejected: :reason', ['reason' => $e->getMessage()]), previous: $e);
        }
    }

    /**
     * @param  array<string, string>  $config
     * @param  Payload  $incident
     */
    private function email(array $config, string $event, array $incident): null
    {
        Mail::to(array_values(array_filter(array_map(trim(...), explode(',', $config['to'])))))
            ->send(new IncidentNotificationMail($event, $incident));

        return null;
    }
}
