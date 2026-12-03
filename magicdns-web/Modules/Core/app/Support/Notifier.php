<?php

declare(strict_types=1);

namespace Modules\Core\Support;

use App\Models\User;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Notification;
use Modules\Core\Enums\Permission;
use Modules\Core\Events\NotificationRaisedEvent;
use Modules\Core\Http\Controllers\PreferencesController;
use Modules\Core\Notifications\SystemNotification;
use Modules\Core\Settings\NotificationSettings;

/**
 * Entry point of the notification center (docs/16 C39), for every module: checks the event switch of
 * NotificationSettings, suppresses repeats inside `mute_minutes`, stores the notification for the audience and
 * forwards it to the alert e-mail and, through NotificationRaisedEvent, to the signed webhooks (Telemetry).
 *
 * Events: those of NotificationSettings::EVENTS can be switched off; others (`permission_denied`, `backup_done`,
 * `backup_failed`, `approval_request`, `test`) are always on. Emitters: node_down / replication_failed (Telemetry
 * incidents), expiring (NotifyExpiringCommand), suspicious_login (Fortify), zone_changed and approval_request (Zones),
 * backup_done / backup_failed (RunBackupAction).
 */
final class Notifier
{
    /** Personal events a user can turn off in Profile › Preferences (docs/16 C28): event → preference flag. */
    private const array USER_PREFERENCES = ['approval_request' => 'notify_approval_requests'];

    /** Events for the recipients only: never forwarded to the alert e-mail or the webhooks. */
    private const array PERSONAL = ['permission_denied', 'approval_request'];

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
        $preference = self::USER_PREFERENCES[$event] ?? null;
        Notification::send($recipients->unique(fn (User $u): string => (string) $u->getKey())
            ->filter(fn (User $u): bool => $u->canAccess() && ($preference === null || (bool) PreferencesController::of($u)[$preference]))
            ->values(), $notification);

        if (! in_array($event, self::PERSONAL, true)) {
            self::forward($settings, $notification);
        }

        return true;
    }

    /**
     * Users who marked the zone as a favorite and keep "failures in my favorite zones" on (docs/16 C28): extra
     * recipients of that zone's replication failures.
     *
     * @return list<User>
     */
    public static function favoriteWatchers(string $zoneId): array
    {
        return User::query()->whereIn('id', DB::table('user_favorite_zones')->where('zone_id', $zoneId)->select('user_id'))->get()
            ->filter(fn (User $u): bool => (bool) PreferencesController::of($u)['notify_favorite_failures'])
            ->values()->all();
    }

    private static function forward(NotificationSettings $settings, SystemNotification $notification): void
    {
        if ($settings->alert_email !== null && $settings->alert_email !== '') {
            Notification::route('mail', $settings->alert_email)->notify($notification);
        }

        NotificationRaisedEvent::dispatch($notification->event, $notification->title, $notification->body, $notification->url, $notification->severity);
    }
}
