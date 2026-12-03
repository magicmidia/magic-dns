<?php

declare(strict_types=1);

namespace Modules\Telemetry\Events;

use Illuminate\Broadcasting\PrivateChannel;
use Illuminate\Contracts\Broadcasting\ShouldBroadcastNow;

/**
 * Live system logs signal (≤ 1 per second, docs/16 C24) on the private channel `system-logs`: how many rows arrived,
 * the highest level among them and up to when. The page fetches the rows with its own filters (`since`).
 */
final class SystemLogsTailed implements ShouldBroadcastNow
{
    public const string CHANNEL = 'system-logs';

    public function __construct(public int $count, public string $maxLevel, public string $until) {}

    public function broadcastOn(): PrivateChannel
    {
        return new PrivateChannel(self::CHANNEL);
    }

    public function broadcastAs(): string
    {
        return 'system-logs';
    }
}
