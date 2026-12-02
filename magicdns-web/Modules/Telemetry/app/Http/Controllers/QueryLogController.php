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
use Modules\Core\Contracts\ClusterScope;
use Modules\Core\Enums\Permission;
use Modules\Telemetry\Contracts\QueryLogRepository;
use Modules\Telemetry\Events\QueryLogsTailed;
use Modules\Telemetry\Support\QueryLogFilters;

/**
 * Tela 7 (docs/04): the page renders the first rows; "load more" and the Live Tail fallback poll `rows()` (JSON).
 */
final class QueryLogController
{
    public const int PAGE = 100;

    public function index(Request $request, QueryLogRepository $logs, ClusterScope $clusters): Response
    {
        $errors = [];
        $nodeIds = self::clusterNodes($request, $clusters);
        try {
            $filters = QueryLogFilters::fromRequest($request)->withNodeIds($nodeIds);
            $page = $logs->search($filters, self::PAGE);
        } catch (ValidationException $e) {
            [$filters, $page, $errors] = [QueryLogFilters::none(), ['rows' => [], 'next_cursor' => null], $e->errors()];
        }

        // shortcut: reads Nodes' table directly for names (no Nodes read contract yet).
        $nodes = DB::table('nodes')->orderBy('name')->pluck('name', 'id');

        return Inertia::render('Telemetry::QueryLogs', [
            'filters' => [...$request->only(['domain', 'client', 'node', 'qtype', 'rcode', 'source', 'protocol', 'from', 'to']), ...$filters->toArray()],
            'filterErrors' => array_map(fn (array $messages): string => $messages[0], $errors),
            'rows' => self::named($page['rows'], $nodes->all()),
            'nextCursor' => $page['next_cursor'],
            'nodes' => $nodes->map(fn (string $name, string $id): array => ['id' => $id, 'name' => $name])->values(),
            'sources' => QueryLogFilters::SOURCES,
            'protocols' => QueryLogFilters::PROTOCOLS,
            'channel' => QueryLogsTailed::CHANNEL,
            'can' => ['filter' => $request->user()?->can(Permission::FilteringManage->value) ?? false],
        ]);
    }

    /**
     * `cursor` → next page (newest first); `since` → rows newer than it (oldest first, Live Tail).
     */
    public function rows(Request $request, QueryLogRepository $logs, ClusterScope $clusters): JsonResponse
    {
        $request->validate(['cursor' => ['nullable', 'string', 'max:200'], 'since' => ['nullable', 'date']]);
        $filters = QueryLogFilters::fromRequest($request)->withNodeIds(self::clusterNodes($request, $clusters));
        $nodes = DB::table('nodes')->pluck('name', 'id')->all();

        if ($request->filled('since')) {
            return response()->json(['rows' => self::named($logs->tail($filters, CarbonImmutable::parse((string) $request->query('since'))), $nodes)]);
        }

        $page = $logs->search($filters, self::PAGE, $request->query('cursor') === null ? null : (string) $request->query('cursor'));

        return response()->json(['rows' => self::named($page['rows'], $nodes), 'next_cursor' => $page['next_cursor']]);
    }

    /**
     * @param  list<array<string, mixed>>  $rows
     * @param  array<string, string>  $nodes
     * @return list<array<string, mixed>>
     */
    private static function named(array $rows, array $nodes): array
    {
        return array_map(fn (array $r): array => [...$r, 'node' => $nodes[$r['node_id']] ?? $r['node_id']], $rows);
    }

    /**
     * Nodes of the global cluster filter (docs/16 C14): `?cluster=` wins over the saved preference; null = all.
     *
     * @return list<string>|null
     */
    private static function clusterNodes(Request $request, ClusterScope $clusters): ?array
    {
        $requested = $request->query('cluster');

        return $clusters->nodeIds($clusters->selected($request->user(), is_string($requested) ? $requested : null));
    }
}
