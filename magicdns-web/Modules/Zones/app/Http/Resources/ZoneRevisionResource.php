<?php

declare(strict_types=1);

namespace Modules\Zones\Http\Resources;

use Illuminate\Http\Request;
use Illuminate\Http\Resources\Json\JsonResource;
use Modules\Zones\Models\ZoneRevision;

/**
 * @mixin ZoneRevision
 */
final class ZoneRevisionResource extends JsonResource
{
    /**
     * @return array<string, mixed>
     */
    public function toArray(Request $request): array
    {
        return [
            'serial' => $this->serial,
            'diff_summary' => $this->diff_summary,
            'created_at' => $this->created_at?->toIso8601ZuluString(),
        ];
    }
}
