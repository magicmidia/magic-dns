<?php

declare(strict_types=1);

namespace Modules\Zones\Http\Resources;

use Illuminate\Http\Request;
use Illuminate\Http\Resources\Json\JsonResource;
use Modules\Zones\Models\Zone;

/**
 * Zone shape of the public API v1 (docs/08). Callers load the records count.
 *
 * @mixin Zone
 */
final class ZoneResource extends JsonResource
{
    /**
     * @return array<string, mixed>
     */
    public function toArray(Request $request): array
    {
        return [
            'id' => $this->id,
            'name' => $this->name,
            'type' => $this->type->value,
            'serial' => $this->serial,
            'records_count' => (int) $this->records_count,
            'dnssec' => (bool) $this->dnssec_enabled,
            'forwarders' => $this->destinations(),
            'soa' => [
                'primary_ns' => $this->soa_primary_ns,
                'admin_email' => $this->soa_admin_email,
                'refresh' => $this->soa_refresh,
                'retry' => $this->soa_retry,
                'expire' => $this->soa_expire,
                'minimum' => $this->soa_minimum,
            ],
            'updated_at' => $this->updated_at?->toIso8601ZuluString(),
        ];
    }
}
