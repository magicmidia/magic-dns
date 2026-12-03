<?php

declare(strict_types=1);

namespace Modules\Telemetry\Jobs;

use Carbon\CarbonImmutable;
use Illuminate\Contracts\Queue\ShouldBeUnique;
use Illuminate\Contracts\Queue\ShouldQueue;
use Illuminate\Foundation\Queue\Queueable;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Log;
use Illuminate\Support\Facades\Schema;
use Modules\Core\Settings\LogSettings;
use Modules\Core\Support\Dialect;
use Modules\Telemetry\Models\Integration;
use Modules\Telemetry\Support\Logs\LogExporter;
use Throwable;

/**
 * Every minute (docs/16 C38): sends what happened since each stream's cursor (LogSettings.export_cursors) to the
 * export destination, in batches. A stream starts at "now" (no history). On failure the cursor stays and the next
 * run retries; one system log ERROR per failing run.
 *
 * @phpstan-import-type Event from LogExporter
 */
final class ExportLogsJob implements ShouldBeUnique, ShouldQueue
{
    use Queueable;

    public const int BATCH = 1000;

    /** Batches per stream per run (backlog drains over the next runs). */
    private const int MAX_BATCHES = 20;

    public int $tries = 1;

    public int $uniqueFor = 120;

    public function handle(LogSettings $settings): void
    {
        if ($settings->export_enabled && $settings->export_address !== '') {
            $cursors = $this->ship($settings->export_streams, $settings->export_cursors,
                fn (array $events) => LogExporter::send($settings->export_destination, $settings->export_address, $settings->export_format, $events), 'Log export');
            $settings->export_cursors = $cursors;
            $settings->save();
        }

        // Elasticsearch integration (docs/16 C29): same streams, its own cursors.
        $elastic = Integration::ofType('elasticsearch');
        if ($elastic !== null && $elastic->enabled) {
            $config = $elastic->config;
            $info = $elastic->info ?? [];
            $info['cursors'] = $this->ship((array) ($config['streams'] ?? []), (array) ($info['cursors'] ?? []),
                fn (array $events) => LogExporter::send('elasticsearch', (string) $config['url'], 'json', $events, ['index' => (string) $config['index'], 'api_key' => (string) ($config['api_key'] ?? '')]),
                'Elasticsearch export', $elastic);
            $elastic->forceFill(['info' => $info])->save();
        }
    }

    /**
     * @param  array<int|string, mixed>  $streams
     * @param  array<string, string>  $cursors
     * @param  callable(list<Event>): void  $send
     * @return array<string, string> the cursors after what was sent
     */
    private function ship(array $streams, array $cursors, callable $send, string $label, ?Integration $integration = null): array
    {
        try {
            foreach (array_intersect($streams, LogExporter::STREAMS) as $stream) {
                if (! isset($cursors[$stream])) {
                    $cursors[$stream] = $this->head($stream);

                    continue;
                }
                for ($i = 0; $i < self::MAX_BATCHES; $i++) {
                    [$events, $next] = $this->read($stream, $cursors[$stream]);
                    $send($events);
                    $cursors[$stream] = $next;
                    if (count($events) < self::BATCH) {
                        break;
                    }
                }
            }
            $integration?->forceFill(['last_sync_at' => now(), 'last_error' => null]);
        } catch (Throwable $e) {
            Log::channel('system')->error($label.' failed: '.$e->getMessage(), ['source' => 'queue']);
            $integration?->forceFill(['last_error' => mb_substr($e->getMessage(), 0, 1000)]);
        }

        return $cursors;
    }

    /**
     * Current end of a stream: export starts after it.
     */
    private function head(string $stream): string
    {
        return match ($stream) {
            'queries' => now()->toIso8601ZuluString('microsecond'),
            'audit' => (string) DB::table('activity_log')->max('id'),
            default => Schema::hasTable('login_events') ? (string) DB::table('login_events')->max('id') : '',
        };
    }

    /**
     * @return array{0: list<Event>, 1: string} events after the cursor, and the new cursor
     */
    private function read(string $stream, string $cursor): array
    {
        return match ($stream) {
            'queries' => $this->queries($cursor),
            'audit' => $this->byId('activity_log', $cursor, fn (object $r): array => [
                'stream' => 'audit', 'at' => CarbonImmutable::parse($r->created_at)->toIso8601ZuluString('millisecond'), 'severity' => 5,
                'action' => trim($r->log_name.'.'.($r->event ?? 'log'), '.'), 'message' => (string) $r->description,
                'fields' => ['causer_id' => $r->causer_id, 'subject_type' => $r->subject_type, 'subject_id' => $r->subject_id],
            ]),
            default => Schema::hasTable('login_events') ? $this->byId('login_events', $cursor, fn (object $r): array => [
                'stream' => 'access', 'at' => CarbonImmutable::parse($r->created_at)->toIso8601ZuluString('millisecond'),
                'severity' => $r->result === 'failure' ? 4 : 6, 'action' => 'auth.'.$r->event,
                'message' => sprintf('%s %s %s', $r->event, $r->result, $r->email ?? $r->user_id ?? '-'),
                'fields' => ['user_id' => $r->user_id, 'email' => $r->email, 'ip' => $r->ip, 'result' => $r->result],
            ]) : [[], $cursor],
        };
    }

    /**
     * ULID tables: the id is the cursor.
     *
     * @param  callable(object): Event  $map
     * @return array{0: list<Event>, 1: string}
     */
    private function byId(string $table, string $cursor, callable $map): array
    {
        $rows = DB::table($table)->when($cursor !== '', fn ($q) => $q->where('id', '>', $cursor))->orderBy('id')->limit(self::BATCH)->get();

        return [$rows->map($map)->values()->all(), $rows->isEmpty() ? $cursor : (string) $rows->last()->id];
    }

    /**
     * query_logs has no id: the cursor is `logged_at`. Rows of the last few seconds wait (late gateway batches), and a
     * full batch stops before its last timestamp so rows sharing it are read whole next time.
     *
     * @return array{0: list<Event>, 1: string}
     */
    private function queries(string $cursor): array
    {
        $until = now()->subSeconds(5);
        $rows = DB::table('query_logs')->where('logged_at', '>', CarbonImmutable::parse($cursor))->where('logged_at', '<=', $until)
            ->orderBy('logged_at')->limit(self::BATCH)->get(['logged_at', 'node_id', 'client_ip', 'qname', 'qtype', 'rcode', 'protocol', 'source', 'latency_us']);
        if ($rows->count() === self::BATCH) {
            $last = $rows->last()->logged_at;
            $trimmed = $rows->reject(fn (object $r): bool => $r->logged_at === $last);
            // shortcut: more than BATCH rows in one microsecond lose the excess; raise BATCH if a gateway ever does that.
            $rows = $trimmed->isEmpty() ? $rows : $trimmed;
        }
        $at = fn (object $r): CarbonImmutable => CarbonImmutable::parse($r->logged_at, Dialect::isPgsql() ? null : 'UTC');

        return [
            $rows->map(fn (object $r): array => [
                'stream' => 'queries', 'at' => $at($r)->toIso8601ZuluString('millisecond'), 'severity' => 6,
                'action' => 'dns.'.strtolower((string) $r->source), 'message' => sprintf('%s %s %s', $r->qname, $r->qtype, $r->rcode),
                'fields' => ['node_id' => $r->node_id, 'client_ip' => $r->client_ip, 'qname' => $r->qname, 'qtype' => $r->qtype, 'rcode' => $r->rcode,
                    'protocol' => $r->protocol, 'latency_us' => (int) $r->latency_us],
            ])->values()->all(),
            $rows->isEmpty() ? $cursor : $at($rows->last())->toIso8601ZuluString('microsecond'),
        ];
    }
}
