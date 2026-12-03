<?php

declare(strict_types=1);

namespace Modules\Telemetry\Http\Controllers;

use Carbon\CarbonImmutable;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\DB;
use Illuminate\Validation\ValidationException;
use Inertia\Inertia;
use Inertia\Response;
use Modules\Core\Settings\LogSettings;
use Modules\Telemetry\Events\SystemLogsTailed;
use Modules\Telemetry\Logging\SystemLogHandler;
use Modules\Telemetry\Support\SystemLogQuery;
use Symfony\Component\HttpFoundation\StreamedResponse;

/**
 * M-LOGS (docs/16 C24): history (period + cursor) and live mode (`since`, signalled by SystemLogsTailed).
 *
 * @phpstan-import-type SystemLogRow from SystemLogQuery
 */
final class SystemLogController
{
    public const int PAGE = 200;

    /** Rows in one `.log` export. */
    public const int EXPORT_MAX = 100_000;

    public function index(Request $request, LogSettings $settings): Response
    {
        $errors = [];
        try {
            $query = SystemLogQuery::fromRequest($request);
            $page = $query->page(self::PAGE);
            $histogram = $query->levelCounts();
        } catch (ValidationException $e) {
            [$page, $histogram, $errors] = [['rows' => [], 'next_cursor' => null], [], $e->errors()];
        }
        // shortcut: reads Nodes' table directly for names (no Nodes read contract yet), like the query logs page.
        $nodes = DB::table('nodes')->where('driver_type', 'magic-dns')->orderBy('name')->pluck('name', 'id');
        $failing = DB::table('system_logs')->where('source', 'node')->where('level', 'ERROR')->orderByDesc('logged_at')->value('node_id');

        return Inertia::render('Telemetry::SystemLogs', [
            'filters' => $request->only(['sources', 'levels', 'q', 'regex', 'from', 'to']),
            'filterErrors' => array_map(fn (array $messages): string => $messages[0], $errors),
            'rows' => self::named($page['rows'], $nodes->all()),
            'nextCursor' => $page['next_cursor'],
            'histogram' => $histogram,
            'sources' => [
                ...array_map(fn (string $s): array => ['value' => $s, 'label' => $s], SystemLogQuery::FIXED_SOURCES),
                ...$nodes->map(fn (string $name, string $id): array => ['value' => 'node:'.$id, 'label' => $name])->values()->all(),
            ],
            'levels' => SystemLogHandler::LEVELS,
            'lastFailingNode' => $failing === null ? null : 'node:'.trim((string) $failing),
            'retentionDays' => $settings->system_retention_days,
            'channel' => SystemLogsTailed::CHANNEL,
            'bufferSize' => 400,
        ]);
    }

    /**
     * `cursor` → next page (newest first); `since` → rows newer than it (oldest first, live); first page also
     * carries the level histogram.
     */
    public function rows(Request $request): JsonResponse
    {
        $request->validate(['cursor' => ['nullable', 'string', 'max:200'], 'since' => ['nullable', 'date']]);
        $query = SystemLogQuery::fromRequest($request);
        $nodes = DB::table('nodes')->pluck('name', 'id')->all();

        if ($request->filled('since')) {
            return response()->json(['rows' => self::named($query->since(CarbonImmutable::parse((string) $request->query('since')), 400), $nodes)]);
        }

        $cursor = $request->query('cursor');
        $page = $query->page(self::PAGE, is_string($cursor) ? $cursor : null);

        return response()->json([
            'rows' => self::named($page['rows'], $nodes),
            'next_cursor' => $page['next_cursor'],
            'histogram' => $cursor === null ? $query->levelCounts() : null,
        ]);
    }

    /**
     * Plain-text `.log` of the filtered rows, oldest first (at most EXPORT_MAX lines).
     */
    public function export(Request $request): StreamedResponse
    {
        $query = SystemLogQuery::fromRequest($request);
        $nodes = DB::table('nodes')->pluck('name', 'id')->all();

        return response()->streamDownload(function () use ($query, $nodes): void {
            foreach ($query->cursor(self::EXPORT_MAX) as $row) {
                echo self::line($row, $nodes)."\n";
            }
        }, 'magicdns-system-'.now('UTC')->format('Ymd-His').'.log', ['Content-Type' => 'text/plain; charset=utf-8']);
    }

    /**
     * `2026-12-02T10:00:00.123456Z ERROR [node/ns1] sync: message {"k":"v"}`
     *
     * @param  SystemLogRow  $row
     * @param  array<string, string>  $nodes
     */
    public static function line(array $row, array $nodes): string
    {
        $origin = $row['source'].($row['node_id'] !== null ? '/'.($nodes[$row['node_id']] ?? $row['node_id']) : '');
        $fields = $row['fields'] === null ? '' : ' '.json_encode($row['fields'], JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);

        return sprintf('%s %-6s [%s] %s: %s%s', $row['logged_at'], $row['level'], $origin, $row['target'],
            str_replace(["\r", "\n"], ['', '\n'], $row['message']), $fields);
    }

    /**
     * @param  list<SystemLogRow>  $rows
     * @param  array<string, string>  $nodes
     * @return list<array<string, mixed>>
     */
    private static function named(array $rows, array $nodes): array
    {
        return array_map(fn (array $r): array => [...$r, 'node' => $r['node_id'] === null ? null : ($nodes[$r['node_id']] ?? $r['node_id'])], $rows);
    }
}
