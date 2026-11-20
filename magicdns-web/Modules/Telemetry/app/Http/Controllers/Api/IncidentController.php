<?php

declare(strict_types=1);

namespace Modules\Telemetry\Http\Controllers\Api;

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
    public function index(Request $request): AnonymousResourceCollection
    {
        $perPage = (int) ($request->validate(['per_page' => ['integer', 'between:1,200']])['per_page'] ?? 50);

        $incidents = QueryBuilder::for(Incident::query()->withNames())
            ->allowedFilters(AllowedFilter::exact('status'), AllowedFilter::exact('severity'), AllowedFilter::exact('category'))
            ->latest()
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
