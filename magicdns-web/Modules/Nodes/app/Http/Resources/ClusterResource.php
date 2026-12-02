<?php

declare(strict_types=1);

namespace Modules\Nodes\Http\Resources;

use Illuminate\Http\Request;
use Illuminate\Http\Resources\Json\JsonResource;
use Modules\Nodes\Models\Cluster;

/**
 * Cluster shape of the public API v1 (docs/08). Callers load the nodes count.
 *
 * @mixin Cluster
 */
final class ClusterResource extends JsonResource
{
    /**
     * @return array<string, mixed>
     */
    public function toArray(Request $request): array
    {
        return [
            'id' => $this->id,
            'name' => $this->name,
            'description' => $this->description,
            'default_ttl' => (int) $this->default_ttl,
            'anycast_ipv4' => $this->anycast_ipv4,
            'anycast_ipv6' => $this->anycast_ipv6,
            'nodes_count' => (int) $this->nodes_count,
            'created_at' => $this->created_at?->toIso8601ZuluString(),
        ];
    }
}
