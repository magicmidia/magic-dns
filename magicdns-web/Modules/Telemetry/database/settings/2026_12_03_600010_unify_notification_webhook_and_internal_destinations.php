<?php

declare(strict_types=1);

use Illuminate\Support\Facades\DB;
use Illuminate\Support\Str;
use Spatie\LaravelSettings\Migrations\SettingsMigration;

/**
 * Onda 12 decisions: "allow internal destinations" (on by default) for webhooks, notification channels and
 * integrations; the notification webhook URL becomes a signed webhook (docs/16 C30) subscribed to the notification
 * events.
 */
return new class extends SettingsMigration
{
    public function up(): void
    {
        $this->migrator->add('telemetry.allow_internal_destinations', true);

        if (! $this->migrator->exists('notifications.webhook_url')) {
            return;
        }
        $url = null;
        $this->migrator->update('notifications.webhook_url', function (?string $value) use (&$url): ?string {
            $url = $value;

            return $value;
        });
        if ($url !== null && $url !== '') {
            DB::table('webhooks')->insert(['id' => strtolower((string) Str::ulid()), 'url' => $url, 'format' => 'json', 'retries' => 5, 'timeout' => 5,
                'events' => json_encode(['replication_failed', 'node_down', 'expiring', 'suspicious_login', 'zone_changed']),
                'active' => true, 'created_at' => now(), 'updated_at' => now()]);
        }
        $this->migrator->delete('notifications.webhook_url');
    }
};
