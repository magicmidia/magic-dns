<?php

declare(strict_types=1);

namespace Modules\Telemetry\Actions;

use Illuminate\Validation\ValidationException;
use InvalidArgumentException;
use Modules\Telemetry\Enums\ChannelType;
use Modules\Telemetry\Enums\Severity;
use Modules\Telemetry\Models\NotificationChannel;

/**
 * Validates the per-type config at the boundary. Secret fields left empty on update keep their stored value.
 * Vendor channels only accept the vendor's own host (no SSRF surface); generic webhooks pass the SSRF guard.
 */
final class SaveNotificationChannelAction
{
    private const array VENDOR_PREFIXES = [
        'slack' => ['https://hooks.slack.com/'],
        'discord' => ['https://discord.com/api/webhooks/', 'https://discordapp.com/api/webhooks/'],
    ];

    /**
     * @param  array{name: string, type: string, min_severity: string, enabled: bool, config: array<string, mixed>}  $input
     *
     * @throws ValidationException
     */
    public function handle(array $input, ?NotificationChannel $channel = null): NotificationChannel
    {
        $type = $channel->type ?? ChannelType::from($input['type']);
        $stored = $channel === null ? [] : $channel->config;
        $config = [];
        $errors = [];

        foreach ($type->configKeys() as $key) {
            $value = trim(is_scalar($input['config'][$key] ?? null) ? (string) $input['config'][$key] : '');
            $config[$key] = $value === '' && in_array($key, $type->secretKeys(), true) ? (string) ($stored[$key] ?? '') : $value;
            if ($config[$key] === '' || strlen($config[$key]) > 2048) {
                $errors['config.'.$key] = __('This field is required.');
            }
        }

        if ($errors === []) {
            $errors = $this->check($type, $config);
        }
        if ($errors !== []) {
            throw ValidationException::withMessages($errors);
        }

        $channel ??= new NotificationChannel(['type' => $type]);
        $channel->fill([
            'name' => trim($input['name']),
            'min_severity' => Severity::from($input['min_severity']),
            'enabled' => $input['enabled'],
            'config' => $config,
        ])->save();

        return $channel;
    }

    /**
     * @param  array<string, string>  $config
     * @return array<string, string>
     */
    private function check(ChannelType $type, array &$config): array
    {
        switch ($type) {
            case ChannelType::Webhook:
                $scheme = strtolower((string) parse_url($config['url'], PHP_URL_SCHEME));
                if (filter_var($config['url'], FILTER_VALIDATE_URL) === false || ! in_array($scheme, ['http', 'https'], true)) {
                    return ['config.url' => __('Use an http(s) URL.')];
                }
                if (! config('telemetry.notifications.allow_private_hosts')) {
                    try {
                        SendNotificationAction::publicTarget($config['url']);
                    } catch (InvalidArgumentException $e) {
                        return ['config.url' => $e->getMessage()];
                    }
                }
                if (strlen($config['secret']) < 16) {
                    return ['config.secret' => __('Use a secret of at least 16 characters.')];
                }

                return [];
            case ChannelType::Slack:
            case ChannelType::Discord:
                foreach (self::VENDOR_PREFIXES[$type->value] as $prefix) {
                    if (str_starts_with($config['url'], $prefix) && filter_var($config['url'], FILTER_VALIDATE_URL) !== false) {
                        return [];
                    }
                }

                return ['config.url' => __('Use the incoming webhook URL (:prefix…).', ['prefix' => self::VENDOR_PREFIXES[$type->value][0]])];
            case ChannelType::Telegram:
                return array_filter([
                    'config.bot_token' => preg_match('/^\d{3,}:[A-Za-z0-9_-]{30,}$/', $config['bot_token']) === 1 ? null : __('Invalid bot token.'),
                    'config.chat_id' => preg_match('/^(-?\d{1,20}|@[A-Za-z0-9_]{5,64})$/', $config['chat_id']) === 1 ? null : __('Invalid chat id.'),
                ]);
            case ChannelType::Email:
                $emails = array_values(array_filter(array_map(trim(...), preg_split('/[\s,;]+/', $config['to']) ?: [])));
                if ($emails === [] || count($emails) > 20 || array_filter($emails, fn (string $e): bool => filter_var($e, FILTER_VALIDATE_EMAIL) === false) !== []) {
                    return ['config.to' => __('Use up to 20 e-mail addresses separated by commas.')];
                }
                $config['to'] = implode(', ', $emails);

                return [];
            case ChannelType::Pagerduty:
                return preg_match('/^[A-Za-z0-9]{32}$/', $config['routing_key']) === 1 ? [] : ['config.routing_key' => __('Invalid integration (routing) key.')];
        }
    }
}
