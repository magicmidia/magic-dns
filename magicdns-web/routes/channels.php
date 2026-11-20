<?php

declare(strict_types=1);

use Illuminate\Support\Facades\Broadcast;
use Modules\Core\Enums\Permission;
use Modules\Telemetry\Events\QueryLogsTailed;

Broadcast::channel('App.Models.User.{id}', fn ($user, $id): bool => (string) $user->id === (string) $id);

// Live Tail of the query logs (docs/11 §4).
Broadcast::channel(QueryLogsTailed::CHANNEL, fn ($user): bool => $user->can(Permission::TelemetryView->value));
