<?php

declare(strict_types=1);

use Illuminate\Support\Facades\Broadcast;
use Modules\Core\Contracts\ClusterScope;
use Modules\Core\Enums\Permission;
use Modules\Telemetry\Events\QueryLogsTailed;
use Modules\Telemetry\Events\SystemLogsTailed;

Broadcast::channel('App.Models.User.{id}', fn ($user, $id): bool => (string) $user->id === (string) $id);

// Live Tail of the query logs (docs/11 §4).
Broadcast::channel(QueryLogsTailed::CHANNEL, fn ($user): bool => $user->can(Permission::TelemetryView->value));

// Live Overview (docs/16 C17): `overview.all` or `overview.{clusterId}` of a cluster the user can see.
Broadcast::channel('overview.{scope}', fn ($user, string $scope): bool => $user->can(Permission::TelemetryView->value)
    && ($scope === 'all' || in_array($scope, array_column(app(ClusterScope::class)->options($user), 'id'), true)));

// Live system logs (docs/16 C24).
Broadcast::channel(SystemLogsTailed::CHANNEL, fn ($user): bool => $user->can(Permission::LogsSystemView->value));
