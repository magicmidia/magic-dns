<?php

declare(strict_types=1);

namespace Modules\Nodes\Jobs;

use Illuminate\Contracts\Queue\ShouldQueue;
use Illuminate\Foundation\Queue\Queueable;
use Modules\Drivers\Support\DriverException;
use Modules\Nodes\Actions\ForceNodeResyncAction;
use Modules\Nodes\Models\Node;
use Modules\Nodes\States\Degraded;
use Modules\Nodes\States\Offline;
use Modules\Nodes\States\Online;
use Modules\Nodes\States\Pending;
use Modules\Nodes\Support\NodeDriver;

/**
 * Health of external nodes (docs/13 §2), scheduled every 30 s: without a node id it fans out one job per node.
 * A good answer is the external node's heartbeat (last_heartbeat_at, version) and brings it online; a failure takes
 * an online/degraded node offline. Isolated/maintenance nodes are left alone; degraded (zone lag) is
 * ReconcileNodeStateJob's call.
 */
final class PollDriverHealthJob implements ShouldQueue
{
    use Queueable;

    public function __construct(public readonly ?string $nodeId = null) {}

    public function handle(NodeDriver $nodeDriver): void
    {
        if ($this->nodeId === null) {
            Node::query()->external()->whereState('status', [Pending::class, Online::class, Degraded::class, Offline::class])
                ->pluck('id')->each(fn (string $id) => self::dispatch($id));

            return;
        }

        $node = Node::query()->find($this->nodeId);
        if ($node === null || ! $node->isExternal()) {
            return;
        }

        try {
            $health = $nodeDriver->for($node)->getHealthMetrics();
        } catch (DriverException) {
            $health = null;
        }

        if ($health?->online) {
            $node->forceFill(['version' => $health->version ?? $node->version, 'last_heartbeat_at' => now()])->save();
            if ($node->status instanceof Pending || $node->status instanceof Offline) {
                $node->status->transitionTo(Online::class);
            }
            // Engines that keep MagicDNS changes in memory (Unbound control channel) report a restart: push everything again.
            if (($health->details['restarted'] ?? false) === true) {
                app(ForceNodeResyncAction::class)->handle($node);
            }

            return;
        }

        if ($node->status instanceof Online || $node->status instanceof Degraded) {
            $node->status->transitionTo(Offline::class);
        }
    }
}
