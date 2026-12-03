<?php

declare(strict_types=1);

namespace Modules\Zones\Http\Resources;

use Illuminate\Http\Request;
use Illuminate\Http\Resources\Json\JsonResource;
use Modules\Zones\Enums\ZoneType;
use Modules\Zones\Models\Zone;
use Modules\Zones\Support\DnssecPolicy;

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
            // Onda 10 (docs/14 §1): split-horizon view, fixed at creation.
            'view_id' => $this->view_id,
            'view' => $this->view->name,
            'serial' => $this->serial,
            'records_count' => (int) $this->records_count,
            'dnssec' => (bool) $this->dnssec_enabled,
            // Onda 8 (docs/12): signing settings and the DS of each active KSK ([] when unsigned).
            'dnssec_algorithm' => $this->dnssec_algorithm->value,
            'dnssec_denial' => $this->dnssec_denial->value,
            'ds' => $this->dsRecords(),
            'forwarders' => $this->destinations(),
            // docs/16 C1/C2/C7: native zone answering AXFR (what `type = master` creates), clusters ([] = all), catalog.
            'transfer_enabled' => $this->transferEnabled(),
            'cluster_ids' => $this->clusterIds(),
            'in_catalog' => (bool) $this->in_catalog,
            ...match ($this->type) {
                ZoneType::Native => ['transfer' => [
                    'allow' => $this->transfer_allow,
                    'also_notify' => $this->also_notify,
                    'tsig_key_id' => $this->transfer_tsig_key_id,
                ]],
                ZoneType::Slave => ['tsig_key_id' => $this->tsig_key_id],
                default => [],
            },
            'soa' => [
                'primary_ns' => $this->soa_primary_ns,
                'admin_email' => $this->soa_admin_email,
                'refresh' => $this->soa_refresh,
                'retry' => $this->soa_retry,
                'expire' => $this->soa_expire,
                'minimum' => $this->soa_minimum,
            ],
            'updated_at' => $this->updated_at?->toIso8601ZuluString(),
            // docs/16 C26/C34/C35
            'zone_class' => $this->zoneClass(),
            'visibility' => $this->visibility,
            'publish_mode' => $this->publish_mode,
            'critical' => (bool) $this->critical,
            'record_template_id' => $this->record_template_id,
            'dnssec_policy' => DnssecPolicy::of($this->resource),
        ];
    }
}
