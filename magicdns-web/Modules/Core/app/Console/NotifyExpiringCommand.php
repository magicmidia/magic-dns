<?php

declare(strict_types=1);

namespace Modules\Core\Console;

use App\Models\User;
use Illuminate\Console\Command;
use Modules\Core\Models\PersonalAccessToken;
use Modules\Core\Settings\NotificationSettings;
use Modules\Core\Support\Notifier;

/**
 * `expiring` notifications for API tokens (docs/16 C39), at each lead time of NotificationSettings (14 and 3 days by
 * default). Other modules raise their own (TSIG, DNSSEC keys, certificates) through Notifier::send('expiring', …).
 */
final class NotifyExpiringCommand extends Command
{
    protected $signature = 'magicdns:notify:expiring';

    protected $description = 'Notifies owners of API tokens that expire within the configured lead times';

    public function handle(NotificationSettings $settings): int
    {
        $sent = 0;
        foreach ($settings->expiry_lead_days as $days) {
            // One day wide window per lead time; the repeat key keeps a daily run from sending twice.
            $tokens = PersonalAccessToken::query()->with('tokenable')
                ->whereBetween('expires_at', [now()->addDays($days - 1), now()->addDays($days)])->get();

            foreach ($tokens as $token) {
                $owner = $token->tokenable;
                if ($owner instanceof User && Notifier::send('expiring', __('API token ":name" expires in :days days', ['name' => $token->name, 'days' => (string) $days]),
                    __('Create a new token before :date.', ['date' => (string) $token->expires_at?->toDateString()]),
                    url('/profile'), subject: "token:{$token->getKey()}:{$days}", audience: null, users: [$owner], severity: 'warn')) {
                    $sent++;
                }
            }
        }
        $this->info("{$sent} notification(s) sent.");

        return self::SUCCESS;
    }
}
