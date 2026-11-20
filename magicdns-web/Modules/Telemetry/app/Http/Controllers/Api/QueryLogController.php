<?php

declare(strict_types=1);

namespace Modules\Telemetry\Http\Controllers\Api;

use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use Modules\Telemetry\Contracts\QueryLogRepository;
use Modules\Telemetry\Support\QueryLogFilters;

/**
 * GET /api/v1/logs (docs/08): newest first, cursor-paginated.
 */
final class QueryLogController
{
    public function __invoke(Request $request, QueryLogRepository $logs): JsonResponse
    {
        $limit = (int) ($request->validate([
            'limit' => ['nullable', 'integer', 'between:1,1000'],
            'cursor' => ['nullable', 'string', 'max:200'],
        ])['limit'] ?? 100);

        $page = $logs->search(QueryLogFilters::fromRequest($request), $limit, $request->query('cursor') === null ? null : (string) $request->query('cursor'));

        return response()->json(['data' => $page['rows'], 'meta' => ['next_cursor' => $page['next_cursor']]]);
    }
}
