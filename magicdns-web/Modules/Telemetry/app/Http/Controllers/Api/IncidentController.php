<?php

declare(strict_types=1);

namespace Modules\Telemetry\Http\Controllers\Api;

use Dedoc\Scramble\Attributes\QueryParameter;
use Illuminate\Database\Query\Builder;
use Illuminate\Http\Request;
use Illuminate\Http\Resources\Json\AnonymousResourceCollection;
use Illuminate\Support\Facades\DB;
use Modules\Core\Contracts\ClusterScope;
use Modules\Telemetry\Actions\AcknowledgeIncidentAction;
use Modules\Telemetry\Actions\ResolveIncidentAction;
use Modules\Telemetry\Http\Controllers\IncidentController as WebIncidentController;
use Modules\Telemetry\Http\Resources\IncidentResource;
use Modules\Telemetry\Models\Incident;
use Spatie\QueryBuilder\AllowedFilter;
use Spatie\QueryBuilder\QueryBuilder;

/**
 * Public API v1 incidents (docs/08), used by `magic-dns-cli incident list/ack`. Same actions as the Incident Center.
 */
final class IncidentController
{
    /**
     * List incidents (newest first by default).
     */
    #[QueryParameter('filter[status]', description: 'open | acknowledged | resolved (comma-separated).', type: 'string')]
    #[QueryParameter('filter[severity]', description: 'info | warn | crit (comma-separated).', type: 'string')]
    #[QueryParameter('filter[category]', description: 'IncidentCategory value, comma-separated (heartbeat_lost, sync_failed, anomaly_*, blocklist_failed, driver_sync, upstream_down, cache_exhausted, tls_cert_expiring, dnssec_key_expiring, dnssec_resign_late, tsig_rotation_due, config_rejected).', type: 'string')]
    #[QueryParameter('filter[node_id]', description: 'Node ULID or name (comma-separated).', type: 'string')]
    #[QueryParameter('filter[cluster]', description: 'Cluster ULID (incidents of its nodes).', type: 'string')]
    #[QueryParameter('sort', description: '`-created_at` (default), `created_at`, `last_seen_at`, `occurrences`; prefix `-` for descending.', type: 'string')]
    public function index(Request $request, ClusterScope $clusters): AnonymousResourceCollection
    {
        $cluster = $request->input('filter.cluster');
        $nodeIds = $clusters->nodeIds($clusters->selected($request->user(), is_string($cluster) ? $cluster : null, usePreference: false));
        $perPage = (int) ($request->validate(['per_page' => ['integer', 'between:1,200']])['per_page'] ?? 50);

        $incidents = QueryBuilder::for(Incident::query()->withNames()->when($nodeIds !== null, fn ($q) => $q->whereIn('incidents.node_id', (array) $nodeIds)))
            ->allowedFilters(AllowedFilter::exact('status'), AllowedFilter::exact('severity'), AllowedFilter::exact('category'), AllowedFilter::callback('node_id', fn ($query, mixed $value) => $query->whereIn('incidents.node_id', self::nodeIdsByIdOrName((array) $value))), AllowedFilter::callback('cluster', fn () => null))
            ->allowedSorts('created_at', 'last_seen_at', 'occurrences')
            ->defaultSort('-created_at')
            ->paginate($perPage)
            ->withQueryString();

        return IncidentResource::collection($incidents);
    }

    /**
     * The CLI/TUI `--node` passes names; the Web passes ULIDs.
     *
     * @param  array<int|string, mixed>  $values
     */
    private static function nodeIdsByIdOrName(array $values): Builder
    {
        $values = array_values(array_filter(array_map(fn (mixed $v): string => is_scalar($v) ? trim((string) $v) : '', $values)));

        // shortcut: reads Nodes' table directly (no Nodes read contract yet).
        return DB::table('nodes')->select('id')
            ->where(fn (Builder $q) => $q->whereIn('id', array_map('strtolower', $values))->orWhereIn('name', $values));
    }

    public function show(Incident $incident): IncidentResource
    {
        return IncidentResource::make(WebIncidentController::detail($incident->id));
    }

    public function acknowledge(Request $request, Incident $incident, AcknowledgeIncidentAction $ack): IncidentResource
    {
        $ack->handle($incident, (string) $request->user()?->getKey());

        return $this->show($incident);
    }

    public function resolve(Request $request, Incident $incident, ResolveIncidentAction $resolve): IncidentResource
    {
        $note = $request->validate(['note' => ['nullable', 'string', 'max:2000']])['note'] ?? null;
        $resolve->handle($incident, (string) $request->user()?->getKey(), $note);

        return $this->show($incident);
    }
}
