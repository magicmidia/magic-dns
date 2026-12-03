<?php

declare(strict_types=1);

namespace Modules\Nodes\Jobs;

use Illuminate\Contracts\Queue\ShouldBeUnique;
use Illuminate\Contracts\Queue\ShouldQueue;
use Illuminate\Foundation\Queue\Queueable;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Log;
use Modules\Nodes\Models\Node;
use Modules\Nodes\States\Isolated;
use Modules\Nodes\States\Maintenance;
use Modules\Nodes\States\Offline;
use Modules\Nodes\States\Pending;
use Modules\Nodes\Support\NodeProbe;
use Modules\Zones\Contracts\NameserverWithdrawal;

/**
 * Node monitoring (docs/16 C32), every minute; each node is checked at its own `interval_seconds`. A check fails when
 * the node is offline, its test query gets no answer, or its zone lag exceeds the threshold. After FAILURES
 * consecutive failures with `withdraw_ns`, its NS records leave the zones; the first good check puts them back.
 * Isolated and maintenance nodes are not checked (and keep their counter).
 */
final class MonitorNodesJob implements ShouldBeUnique, ShouldQueue
{
    use Queueable;

    public const int FAILURES = 3;

    public int $uniqueFor = 60;

    public function handle(NodeProbe $probe, NameserverWithdrawal $nameservers): void
    {
        foreach (Node::query()->whereNotNull('monitoring')->get() as $node) {
            if ($node->status instanceof Isolated || $node->status instanceof Maintenance) {
                continue;
            }
            $settings = [...self::defaults(), ...($node->monitoring ?? [])];
            $state = $node->monitoring_state ?? [];
            $checked = isset($state['checked_at']) ? strtotime($state['checked_at']) : false;
            if ($checked !== false && now()->getTimestamp() - $checked < (int) $settings['interval_seconds'] - 5) {
                continue;
            }

            $error = $this->check($node, $settings, $probe);
            $failures = $error === null ? 0 : (int) ($state['failures'] ?? 0) + 1;
            $state = [...$state, 'failures' => $failures, 'checked_at' => now()->toIso8601ZuluString(), 'last_error' => $error];

            if ($failures === self::FAILURES && (bool) $settings['alert']) {
                Log::channel('system')->error(sprintf('Node %s failed %d monitoring checks: %s', $node->name, $failures, $error), ['source' => 'app', 'node_id' => $node->id]);
            }
            if ($failures >= self::FAILURES && (bool) $settings['withdraw_ns'] && empty($state['withdrawn_at'])) {
                $state['withdrawn'] = $nameservers->withdraw($node->name);
                $state['withdrawn_at'] = now()->toIso8601ZuluString();
                Log::channel('system')->warning(sprintf('NS of %s withdrawn from %d record(s)', $node->name, count($state['withdrawn'])), ['source' => 'app', 'node_id' => $node->id]);
            } elseif ($error === null && ! empty($state['withdrawn_at'])) {
                $nameservers->restore($state['withdrawn'] ?? []);
                $state['withdrawn'] = [];
                $state['withdrawn_at'] = null;
                Log::channel('system')->info(sprintf('NS of %s restored', $node->name), ['source' => 'app', 'node_id' => $node->id]);
            }

            $node->forceFill(['monitoring_state' => $state])->saveQuietly();
        }
    }

    /**
     * @return array{interval_seconds: int, timeout_ms: int, test_query: string|null, lag_threshold_seconds: int, alert: bool, withdraw_ns: bool}
     */
    public static function defaults(): array
    {
        return ['interval_seconds' => 60, 'timeout_ms' => 2000, 'test_query' => null, 'lag_threshold_seconds' => 300, 'alert' => true, 'withdraw_ns' => false];
    }

    /**
     * @param  array<string, mixed>  $settings
     */
    private function check(Node $node, array $settings, NodeProbe $probe): ?string
    {
        if ($node->status instanceof Offline || $node->status instanceof Pending) {
            return __('Node offline.');
        }
        $ip = $node->getAttribute('ipv4') ?? $node->getAttribute('ipv6');
        if (is_string($settings['test_query']) && $settings['test_query'] !== '' && is_string($ip) && $ip !== '') {
            $failure = $probe->query($ip, $settings['test_query'], (int) $settings['timeout_ms']);
            if ($failure !== null) {
                return __('Test query failed: :error', ['error' => $failure]);
            }
        }
        $lag = (int) DB::table('node_zone_sync')->where('node_id', $node->id)->max('lag_ms');
        if ($lag > (int) $settings['lag_threshold_seconds'] * 1000) {
            return __('Zone lag of :seconds s.', ['seconds' => (string) intdiv($lag, 1000)]);
        }

        return null;
    }
}
