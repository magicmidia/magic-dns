<?php

declare(strict_types=1);

namespace Modules\Telemetry\Events;

use Illuminate\Broadcasting\PrivateChannel;
use Illuminate\Contracts\Broadcasting\ShouldBroadcastNow;

/**
 * Live Tail signal (≤ 1 per second, docs/11 §4) on the private channel `telemetry.query-logs`: only how many rows
 * arrived and up to when. Pages fetch them with their own filters, so no rows (nor client IPs) travel on the socket
 * and the event stays far below Reverb's message size limit at any traffic level.
 */
final class QueryLogsTailed implements ShouldBroadcastNow
{
    public const string CHANNEL = 'telemetry.query-logs';

    public function __construct(public int $count, public string $until) {}

    public function broadcastOn(): PrivateChannel
    {
        return new PrivateChannel(self::CHANNEL);
    }

    public function broadcastAs(): string
    {
        return 'query-logs';
    }
}
