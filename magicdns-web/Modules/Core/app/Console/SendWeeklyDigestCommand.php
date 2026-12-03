<?php

declare(strict_types=1);

namespace Modules\Core\Console;

use App\Models\User;
use Illuminate\Console\Command;
use Illuminate\Support\Traits\Localizable;
use Modules\Core\Contracts\DigestSection;
use Modules\Core\Contracts\ExpiringItems;
use Modules\Core\Enums\Permission;
use Modules\Core\Http\Controllers\PreferencesController;
use Modules\Core\Notifications\WeeklyDigest;
use Modules\Core\Settings\GeneralSettings;
use Modules\Core\Settings\NotificationSettings;

/**
 * Weekly e-mail digest (docs/16 C28) to the users with `notify_weekly_digest` on: the last 7 days of the tagged
 * DigestSection parts (incidents, traffic, zone changes, nodes down) plus the items expiring within the longest
 * `expiring` lead time, for security.manage holders. Nothing is sent to a user with nothing to report.
 */
final class SendWeeklyDigestCommand extends Command
{
    use Localizable;

    protected $signature = 'magicdns:notify:digest';

    protected $description = 'E-mails the weekly digest to the users who turned it on in their preferences';

    public function handle(GeneralSettings $general, NotificationSettings $notifications): int
    {
        [$from, $to] = [now()->subWeek(), now()];
        $leadDays = max([14, ...$notifications->expiry_lead_days]);
        $sent = 0;

        foreach (User::query()->orderBy('id')->get() as $user) {
            $preferences = PreferencesController::of($user);
            if (! $preferences['notify_weekly_digest'] || ! $user->canAccess()) {
                continue;
            }
            $locale = (string) ($preferences['locale'] ?? $general->locale);

            $sections = $this->withLocale($locale, function () use ($user, $from, $to, $leadDays): array {
                $sections = [];
                /** @var iterable<DigestSection> $parts */
                $parts = app()->tagged(DigestSection::TAG);
                foreach ($parts as $part) {
                    array_push($sections, ...$part->sections($user, $from, $to));
                }
                if ($user->checkPermissionTo(Permission::SecurityManage->value)) {
                    $expiring = [];
                    /** @var iterable<ExpiringItems> $sources */
                    $sources = app()->tagged(ExpiringItems::TAG);
                    foreach ($sources as $source) {
                        foreach ($source->between(now(), now()->addDays($leadDays)) as $item) {
                            $expiring[] = $item['title'].' · '.$item['expires_at']->toDateString();
                        }
                    }
                    if ($expiring !== []) {
                        $sections[] = ['title' => __('Expiring in :days days: :count', ['days' => (string) $leadDays, 'count' => (string) count($expiring)]), 'lines' => $expiring, 'url' => url('/')];
                    }
                }

                return $sections;
            });

            if ($sections !== []) {
                $user->notify((new WeeklyDigest(__('Weekly digest: :organization', ['organization' => $general->organization_name], $locale), $sections))->locale($locale));
                $sent++;
            }
        }
        $this->info("{$sent} digest(s) sent.");

        return self::SUCCESS;
    }
}
