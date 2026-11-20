<?php

declare(strict_types=1);

namespace Modules\Nodes\Http\Controllers;

use Illuminate\Http\RedirectResponse;
use Illuminate\Http\Request;
use Modules\Nodes\Models\Cluster;

final class ClusterController
{
    public function store(Request $request): RedirectResponse
    {
        Cluster::query()->create($request->validate([
            'name' => ['required', 'string', 'max:100', 'unique:clusters,name'],
            'description' => ['nullable', 'string', 'max:1000'],
            'default_ttl' => ['sometimes', 'integer', 'min:0', 'max:2147483647'],
            'anycast_ipv4' => ['nullable', 'ipv4'],
            'anycast_ipv6' => ['nullable', 'ipv6'],
        ]));

        return back()->with('success', __('Cluster created.'));
    }

    public function destroy(Cluster $cluster): RedirectResponse
    {
        // nodes.cluster_id is ON DELETE SET NULL: member nodes stay, unassigned.
        $cluster->delete();

        return back()->with('success', __('Cluster deleted.'));
    }
}
