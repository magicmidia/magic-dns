<?php

declare(strict_types=1);

namespace Modules\Nodes\Actions;

use Illuminate\Support\Carbon;
use Illuminate\Support\Str;
use Modules\Nodes\Models\NodeRegistrationToken;

final class IssueRegistrationTokenAction
{
    /**
     * The plaintext token is returned once and never stored.
     *
     * @return array{token: string, expires_at: Carbon}
     */
    public function handle(?string $name, ?string $clusterId, ?string $actorId = null): array
    {
        $token = Str::random(48);

        $registration = NodeRegistrationToken::query()->create([
            'token_hash' => hash('sha256', $token),
            'name' => $name,
            'cluster_id' => $clusterId,
            'expires_at' => now()->addMinutes(15),
            'created_by' => $actorId,
        ]);

        activity()->performedOn($registration)->withProperties(['name' => $name, 'cluster_id' => $clusterId])->log('node registration token issued');

        return ['token' => $token, 'expires_at' => $registration->expires_at];
    }
}
