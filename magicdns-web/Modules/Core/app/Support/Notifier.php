<?php

declare(strict_types=1);

namespace Modules\Core\Support;

use App\Models\User;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\Facades\Log;
use Illuminate\Support\Facades\Notification;
use Modules\Core\Enums\Permission;
use Modules\Core\Notifications\SystemNotification;
use Modules\Core\Settings\NotificationSettings;
use Throwable;

/**
 * Entry point of the notification center (docs/16 C39), for every module: checks the event switch of
 * NotificationSettings, suppresses repeats inside `mute_minutes`, stores the notification for the audience and
 * forwards it to the alert e-mail and webhook.
 *
 * Events: those of NotificationSettings::EVENTS can be switched off; others (`permission_denied`, `backup_done`,
 * `test`) are always on.
 */
final class Notifier
{
    /**
     * @param  string  $subject  what the event is about (zone id, node id…): the repeat-suppression key
     * @param  list<User>  $users  extra recipients besides the holders of $audience
     * @param  'info'|'warn'|'crit'  $severity
     * @return bool false when switched off or suppressed as a repeat
     */
    public static function send(
        string $event,
        string $title,
        string $body,
        ?string $url = null,
        string $subject = '',
        ?Permission $audience = Permission::SettingsManage,
        array $users = [],
        string $severity = 'info',
    ): bool {
        $settings = app(NotificationSettings::class);
        if (in_array($event, NotificationSettings::EVENTS, true) && ! ($settings->events[$event] ?? false)) {
            return false;
        }
        if ($settings->mute_minutes > 0 && ! Cache::add("notify:{$event}:{$subject}", true, $settings->mute_minutes * 60)) {
            return false;
        }

        $notification = new SystemNotification($event, $title, $body, $url, $severity);
        $recipients = collect($users);
        if ($audience !== null) {
            $recipients = $recipients->merge(User::permission($audience->value)->get());
        }
        Notification::send($recipients->unique(fn (User $u): string => (string) $u->getKey())->filter(fn (User $u): bool => $u->canAccess())->values(), $notification);

        if ($event !== 'permission_denied') {
            self::forward($settings, $notification);
        }

        return true;
    }

    private static function forward(NotificationSettings $settings, SystemNotification $notification): void
    {
        if ($settings->alert_email !== null && $settings->alert_email !== '') {
            Notification::route('mail', $settings->alert_email)->notify($notification);
        }

        if ($settings->webhook_url !== null && $settings->webhook_url !== '') {
            try {
                Http::timeout(5)->connectTimeout(3)->withOptions(['allow_redirects' => false])
                    ->post($settings->webhook_url, [...$notification->toArray(new \stdClass), 'at' => now()->toIso8601String()]);
            } catch (Throwable $e) {
                // The URL may embed a token: log the class only.
                Log::warning('notification webhook failed', ['error' => $e::class]);
            }
        }
    }
}
