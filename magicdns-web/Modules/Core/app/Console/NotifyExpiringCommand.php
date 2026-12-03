<?php

declare(strict_types=1);

namespace Modules\Core\Console;

use App\Models\User;
use Illuminate\Console\Command;
use Modules\Core\Contracts\ExpiringItems;
use Modules\Core\Enums\Permission;
use Modules\Core\Models\PersonalAccessToken;
use Modules\Core\Settings\NotificationSettings;
use Modules\Core\Support\Notifier;

/**
 * `expiring` notifications (docs/16 C39) at each lead time of NotificationSettings (14 and 3 days by default): API
 * tokens to their owners; TLS certificates, DNSSEC keys and TSIG keys (the ExpiringItems tagged by Nodes and Zones)
 * to the security.manage holders.
 */
final class NotifyExpiringCommand extends Command
{
    protected $signature = 'magicdns:notify:expiring';

    protected $description = 'Notifies API token owners and administrators of tokens, certificates and keys that expire within the configured lead times';

    public function handle(NotificationSettings $settings): int
    {
        $sent = 0;
        foreach ($settings->expiry_lead_days as $days) {
            // One day wide window per lead time; the repeat key keeps a daily run from sending twice.
            [$from, $to] = [now()->addDays($days - 1), now()->addDays($days)];
            $tokens = PersonalAccessToken::query()->with('tokenable')->whereBetween('expires_at', [$from, $to])->get();

            foreach ($tokens as $token) {
                $owner = $token->tokenable;
                if ($owner instanceof User && Notifier::send('expiring', __('API token ":name" expires in :days days', ['name' => $token->name, 'days' => (string) $days]),
                    __('Create a new token before :date.', ['date' => (string) $token->expires_at?->toDateString()]),
                    url('/profile'), subject: "token:{$token->getKey()}:{$days}", audience: null, users: [$owner], severity: 'warn')) {
                    $sent++;
                }
            }

            /** @var iterable<ExpiringItems> $sources */
            $sources = app()->tagged(ExpiringItems::TAG);
            foreach ($sources as $source) {
                foreach ($source->between($from, $to) as $item) {
                    if (Notifier::send('expiring', __(':item expires in :days days', ['item' => $item['title'], 'days' => (string) $days]),
                        __('Renew or rotate it before :date.', ['date' => $item['expires_at']->toDateString()]),
                        $item['url'], subject: "{$item['key']}:{$days}", audience: Permission::SecurityManage, severity: $days <= 3 ? 'crit' : 'warn')) {
                        $sent++;
                    }
                }
            }
        }
        $this->info("{$sent} notification(s) sent.");

        return self::SUCCESS;
    }
}
