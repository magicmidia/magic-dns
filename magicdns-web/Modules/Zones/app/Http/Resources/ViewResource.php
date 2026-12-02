<?php

declare(strict_types=1);

namespace Modules\Zones\Http\Resources;

use Illuminate\Http\Request;
use Illuminate\Http\Resources\Json\JsonResource;
use Modules\Zones\Models\View;

/**
 * Split-horizon view of the public API v1 (docs/08, docs/14 §1).
 *
 * @mixin View
 */
final class ViewResource extends JsonResource
{
    /**
     * @return array<string, mixed>
     */
    public function toArray(Request $request): array
    {
        return [
            'id' => $this->id,
            'name' => $this->name,
            'match_cidrs' => $this->match_cidrs,
            'priority' => $this->priority,
            'inherit_default' => (bool) $this->inherit_default,
            'zones_count' => (int) ($this->zones_count ?? $this->zones()->count()),
            'created_at' => $this->created_at?->toIso8601ZuluString(),
        ];
    }
}
