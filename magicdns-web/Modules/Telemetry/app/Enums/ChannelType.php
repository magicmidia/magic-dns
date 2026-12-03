<?php

declare(strict_types=1);

namespace Modules\Telemetry\Enums;

/**
 * Notification channels (docs/11 §6) and the config keys each one needs.
 */
enum ChannelType: string
{
    case Webhook = 'webhook';
    case Slack = 'slack';
    case Discord = 'discord';
    case Telegram = 'telegram';
    case Email = 'email';
    case Pagerduty = 'pagerduty';
    /** Microsoft Teams incoming webhook / Workflows URL (docs/16 C29). */
    case Teams = 'teams';

    /**
     * @return list<string>
     */
    public function configKeys(): array
    {
        return match ($this) {
            self::Webhook => ['url', 'secret'],
            self::Slack, self::Discord, self::Teams => ['url'],
            self::Telegram => ['bot_token', 'chat_id'],
            self::Email => ['to'],
            self::Pagerduty => ['routing_key'],
        };
    }

    /**
     * Keys never sent back to the browser (shown as "set").
     *
     * @return list<string>
     */
    public function secretKeys(): array
    {
        return match ($this) {
            self::Webhook => ['secret'],
            self::Slack, self::Discord, self::Teams => ['url'],
            self::Telegram => ['bot_token'],
            self::Email => [],
            self::Pagerduty => ['routing_key'],
        };
    }
}
