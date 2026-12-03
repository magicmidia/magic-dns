<?php

declare(strict_types=1);

namespace Modules\Core\Settings;

use Spatie\LaravelSettings\Settings;

/**
 * Notification center and alert delivery (docs/16 C39).
 */
class NotificationSettings extends Settings
{
    public const array EVENTS = ['replication_failed', 'node_down', 'expiring', 'suspicious_login', 'zone_changed'];

    /**
     * Event → enabled (keys of self::EVENTS).
     *
     * @var array<string, bool>
     */
    public array $events;

    /**
     * Lead times (days) of the "key/certificate/token expiring" notification.
     *
     * @var list<int>
     */
    public array $expiry_lead_days;

    public ?string $alert_email;

    public ?string $webhook_url;

    /** Same event for the same subject inside this window is suppressed. */
    public int $mute_minutes;

    public static function group(): string
    {
        return 'notifications';
    }

    /**
     * @return array<string, list<mixed>>
     */
    public static function rules(): array
    {
        return [
            'events' => ['required', 'array:'.implode(',', self::EVENTS)],
            'events.*' => ['boolean'],
            'expiry_lead_days' => ['present', 'array', 'max:5'],
            'expiry_lead_days.*' => ['integer', 'distinct', 'between:1,365'],
            'alert_email' => ['nullable', 'email', 'max:255'],
            'webhook_url' => ['nullable', 'url:https,http', 'max:500'],
            'mute_minutes' => ['required', 'integer', 'between:0,10080'],
        ];
    }
}
