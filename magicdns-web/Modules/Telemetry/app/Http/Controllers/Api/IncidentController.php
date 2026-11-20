<?php

declare(strict_types=1);

namespace Modules\Telemetry\Http\Controllers\Api;

use Dedoc\Scramble\Attributes\QueryParameter;
use Illuminate\Http\Request;
use Illuminate\Http\Resources\Json\AnonymousResourceCollection;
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
    #[QueryParameter('filter[category]', description: 'heartbeat_lost | sync_failed | anomaly_nxdomain | anomaly_tunneling | anomaly_burst | blocklist_failed | driver_sync.', type: 'string')]
    #[QueryParameter('filter[node_id]', description: 'Node ULID.', type: 'string')]
    #[QueryParameter('sort', description: '`-created_at` (default), `created_at`, `last_seen_at`, `occurrences`; prefix `-` for descending.', type: 'string')]
    public function index(Request $request): AnonymousResourceCollection
    {
        $perPage = (int) ($request->validate(['per_page' => ['integer', 'between:1,200']])['per_page'] ?? 50);

        $incidents = QueryBuilder::for(Incident::query()->withNames())
            ->allowedFilters(AllowedFilter::exact('status'), AllowedFilter::exact('severity'), AllowedFilter::exact('category'), AllowedFilter::exact('node_id'))
            ->allowedSorts('created_at', 'last_seen_at', 'occurrences')
            ->defaultSort('-created_at')
            ->paginate($perPage)
            ->withQueryString();

        return IncidentResource::collection($incidents);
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
