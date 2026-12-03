<?php

declare(strict_types=1);

namespace Modules\Telemetry\Events;

use Illuminate\Broadcasting\PrivateChannel;
use Illuminate\Contracts\Broadcasting\ShouldBroadcastNow;

/**
 * Live Overview tick (docs/16 C17), at most one per second per channel from `telemetry:live`, on the private
 * channel `overview.all` or `overview.{clusterId}`. Aggregates only (no names, no client IPs).
 */
final class OverviewTicked implements ShouldBroadcastNow
{
    /**
     * @param  array{online: int, total: int}  $nodes
     */
    public function __construct(
        public string $scope,
        public int $t,
        public float $qps,
        public ?float $cache_hit,
        public ?float $blocked,
        public int $errors,
        public array $nodes,
    ) {}

    public static function channel(?string $clusterId): string
    {
        return 'overview.'.($clusterId ?? 'all');
    }

    public function broadcastOn(): PrivateChannel
    {
        return new PrivateChannel(self::channel($this->scope === 'all' ? null : $this->scope));
    }

    public function broadcastAs(): string
    {
        return 'overview.tick';
    }

    /**
     * @return array{t: int, qps: float, cache_hit: float|null, blocked: float|null, errors: int, nodes: array{online: int, total: int}}
     */
    public function broadcastWith(): array
    {
        return ['t' => $this->t, 'qps' => $this->qps, 'cache_hit' => $this->cache_hit, 'blocked' => $this->blocked, 'errors' => $this->errors, 'nodes' => $this->nodes];
    }
}
