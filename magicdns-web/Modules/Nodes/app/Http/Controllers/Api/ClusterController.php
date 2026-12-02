<?php

declare(strict_types=1);

namespace Modules\Nodes\Http\Controllers\Api;

use Illuminate\Http\Request;
use Illuminate\Http\Resources\Json\AnonymousResourceCollection;
use Illuminate\Http\Response;
use Modules\Nodes\Http\Controllers\ClusterController as WebClusterController;
use Modules\Nodes\Http\Resources\ClusterResource;
use Modules\Nodes\Models\Cluster;

/**
 * Public API v1 clusters (docs/16 C2, docs/08): `nodes:read` / `nodes:write`; lists only clusters visible to the token owner.
 */
final class ClusterController
{
    public function index(Request $request): AnonymousResourceCollection
    {
        return ClusterResource::collection(Cluster::query()->visibleTo($request->user())->withCount('nodes')->orderBy('name')->get());
    }

    public function store(Request $request): ClusterResource
    {
        // A freshly created model makes the resource answer 201.
        return ClusterResource::make(Cluster::query()->create(WebClusterController::input($request))->loadCount('nodes'));
    }

    public function show(Cluster $cluster): ClusterResource
    {
        return ClusterResource::make($cluster->loadCount('nodes'));
    }

    public function update(Cluster $cluster, Request $request): ClusterResource
    {
        $cluster->update(WebClusterController::input($request, $cluster));

        return ClusterResource::make($cluster->loadCount('nodes'));
    }

    /**
     * 422 while zones are restricted to the cluster.
     */
    public function destroy(Cluster $cluster): Response
    {
        WebClusterController::delete($cluster);

        return response()->noContent();
    }
}
