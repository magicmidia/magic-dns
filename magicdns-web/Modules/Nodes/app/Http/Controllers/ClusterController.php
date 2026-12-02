<?php

declare(strict_types=1);

namespace Modules\Nodes\Http\Controllers;

use Illuminate\Http\RedirectResponse;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\DB;
use Illuminate\Validation\Rule;
use Illuminate\Validation\ValidationException;
use Modules\Nodes\Models\Cluster;

/**
 * Clusters (Web; the API v1 controller reuses the same input and delete rules, docs/16 C2).
 */
final class ClusterController
{
    public function store(Request $request): RedirectResponse
    {
        Cluster::query()->create(self::input($request));

        return back()->with('success', __('Cluster created.'));
    }

    public function update(Cluster $cluster, Request $request): RedirectResponse
    {
        $cluster->update(self::input($request, $cluster));

        return back()->with('success', __('Cluster updated.'));
    }

    public function destroy(Cluster $cluster): RedirectResponse
    {
        self::delete($cluster);

        return back()->with('success', __('Cluster deleted.'));
    }

    /**
     * @return array<string, mixed>
     */
    public static function input(Request $request, ?Cluster $cluster = null): array
    {
        $required = $cluster === null ? 'required' : 'sometimes';

        return $request->validate([
            'name' => [$required, 'string', 'max:100', Rule::unique('clusters', 'name')->ignore($cluster?->id)],
            'description' => ['nullable', 'string', 'max:1000'],
            'default_ttl' => ['sometimes', 'integer', 'min:0', 'max:2147483647'],
            'anycast_ipv4' => ['nullable', 'ipv4'],
            'anycast_ipv6' => ['nullable', 'ipv6'],
        ]);
    }

    /**
     * Refused while zones are restricted to the cluster (they would silently become "every cluster", docs/16 C2).
     * nodes.cluster_id is ON DELETE SET NULL: member nodes stay, unassigned.
     */
    public static function delete(Cluster $cluster): void
    {
        // shortcut: reads Zones' tables directly (no Zones read contract yet).
        $zones = DB::table('zone_clusters')->join('zones', 'zones.id', '=', 'zone_clusters.zone_id')
            ->where('zone_clusters.cluster_id', $cluster->id)->orderBy('zones.name')->pluck('zones.name');
        if ($zones->isNotEmpty()) {
            throw ValidationException::withMessages(['cluster' => __('Zones restricted to this cluster: :zones', ['zones' => $zones->implode(', ')])]);
        }

        $cluster->delete();
    }
}
