<?php

declare(strict_types=1);

namespace Modules\Telemetry\Listeners;

use Illuminate\Auth\Events\Failed;
use Illuminate\Auth\Events\Lockout;
use Illuminate\Auth\Events\Login;
use Illuminate\Auth\Events\Logout;
use Illuminate\Support\Facades\Log;

/**
 * Source `auth` of the system logs (docs/16 C24). Never logs the password nor the attempted credentials beyond the
 * e-mail.
 */
final class RecordAuthEvent
{
    public function handle(Login|Failed|Logout|Lockout $event): void
    {
        $ip = request()->ip();
        [$level, $message, $fields] = match (true) {
            $event instanceof Login => ['info', 'Login', ['user_id' => $event->user->getAuthIdentifier()]],
            $event instanceof Logout => ['info', 'Logout', ['user_id' => $event->user->getAuthIdentifier()]],
            $event instanceof Failed => ['warning', 'Login failed', ['email' => mb_substr((string) ($event->credentials['email'] ?? ''), 0, 255)]],
            default => ['error', 'Login locked out', ['email' => mb_substr((string) $event->request->input('email', ''), 0, 255)]],
        };

        Log::channel('system')->log($level, $message, ['source' => 'auth', 'ip' => $ip, ...$fields]);
    }
}
