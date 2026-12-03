<?php

declare(strict_types=1);

namespace Modules\Nodes\Actions;

use Illuminate\Support\Facades\DB;
use Illuminate\Validation\ValidationException;
use Modules\Nodes\Models\Node;
use Modules\Nodes\Models\NodeRegistrationToken;
use Modules\Nodes\States\Online;

final readonly class RegisterNodeAction
{
    public function __construct(private RenewNodeCertificateAction $certificate, private ResolveNodeConfigAction $config) {}

    /**
     * Consumes a registration token and returns the new node with its first certificate.
     * Any failure (bad CSR, duplicate name) rolls back, leaving the token usable.
     *
     * @return array{node: Node, certificate_pem: string}
     */
    public function handle(string $token, string $name, string $csrPem, string $version): array
    {
        return DB::transaction(function () use ($token, $name, $csrPem, $version): array {
            $registration = NodeRegistrationToken::query()
                ->where('token_hash', hash('sha256', $token))
                ->lockForUpdate()
                ->first();

            abort_if(
                $registration === null || $registration->used_at !== null || $registration->expires_at->isPast(),
                401,
                'Invalid, expired or already used registration token.',
            );

            $name = $registration->name ?? $name;
            if (Node::query()->where('name', $name)->exists()) {
                throw ValidationException::withMessages(['name' => __('A node with this name already exists.')]);
            }

            $node = Node::query()->create([
                'cluster_id' => $registration->cluster_id,
                'name' => $name,
                'role' => 'edge',
                'driver_type' => 'magic-dns',
                'version' => $version,
                'last_heartbeat_at' => now(),
            ]);
            $node->status->transitionTo(Online::class);

            $registration->update(['used_at' => now(), 'node_id' => $node->id]);
            // Global/cluster node settings apply from the first CheckState (docs/16 C6).
            $this->config->handle([$node->id]);

            return ['node' => $node, 'certificate_pem' => $this->certificate->handle($node, $csrPem)];
        });
    }
}
