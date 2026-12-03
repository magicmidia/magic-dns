<?php

declare(strict_types=1);

namespace Modules\Telemetry\Http\Controllers\Api;

use Dedoc\Scramble\Attributes\QueryParameter;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use Modules\Core\Contracts\ClusterScope;
use Modules\Telemetry\Contracts\QueryLogRepository;
use Modules\Telemetry\Support\QueryLogFilters;

/**
 * GET /api/v1/logs (docs/08): newest first, cursor-paginated.
 */
final class QueryLogController
{
    /**
     * Search query logs.
     */
    #[QueryParameter('domain', description: 'Exact FQDN, or `*.suffix` = only its subdomains.', type: 'string')]
    #[QueryParameter('client', description: 'Client IP or IPv4/IPv6 CIDR.', type: 'string')]
    #[QueryParameter('node', description: 'Node ULID.', type: 'string')]
    #[QueryParameter('qtype', description: 'A, AAAA, MX…', type: 'string')]
    #[QueryParameter('rcode', description: 'NOERROR, NXDOMAIN, SERVFAIL…', type: 'string')]
    #[QueryParameter('source', description: 'auth | cache | upstream | blocked | rewrite', type: 'string')]
    #[QueryParameter('protocol', description: 'udp | tcp | dot | doh | doq', type: 'string')]
    #[QueryParameter('log_only', description: 'true = only queries a log_only blocklist matched (`flags` bit 1).', type: 'boolean')]
    #[QueryParameter('from', description: 'ISO-8601.', type: 'string', format: 'date-time')]
    #[QueryParameter('to', description: 'ISO-8601.', type: 'string', format: 'date-time')]
    #[QueryParameter('filter[cluster]', description: 'Cluster ULID (only its nodes).', type: 'string')]
    public function __invoke(Request $request, QueryLogRepository $logs, ClusterScope $clusters): JsonResponse
    {
        $limit = (int) ($request->validate([
            'limit' => ['nullable', 'integer', 'between:1,1000'],
            'cursor' => ['nullable', 'string', 'max:200'],
        ])['limit'] ?? 100);

        $cluster = $request->input('filter.cluster');
        $filters = QueryLogFilters::fromRequest($request)->withNodeIds($clusters->nodeIds($clusters->selected($request->user(), is_string($cluster) ? $cluster : null, usePreference: false)));
        $page = $logs->search($filters, $limit, $request->query('cursor') === null ? null : (string) $request->query('cursor'));

        return response()->json(['data' => $page['rows'], 'meta' => ['next_cursor' => $page['next_cursor']]]);
    }
}
