<?php

declare(strict_types=1);

namespace Modules\Filtering\Http\Resources;

use Illuminate\Http\Request;
use Illuminate\Http\Resources\Json\JsonResource;
use Modules\Filtering\Models\Blocklist;

/**
 * @mixin Blocklist
 */
final class BlocklistResource extends JsonResource
{
    /**
     * @return array<string, mixed>
     */
    public function toArray(Request $request): array
    {
        return [
            'id' => $this->id,
            'name' => $this->name,
            'source_url' => $this->source_url,
            'format' => $this->format->value,
            'enabled' => $this->enabled,
            'rules_count' => $this->rules_count,
            'sha256' => $this->checksum_sha256,
            'refresh_interval_minutes' => $this->refresh_interval_minutes,
            'last_fetched_at' => $this->last_fetched_at?->toIso8601ZuluString(),
            'last_error' => $this->last_error,
            'catalog_key' => $this->catalog_key,
            'updated_at' => $this->updated_at?->toIso8601ZuluString(),
            // docs/16 C37
            'source' => $this->source,
            'axfr_server' => $this->axfr_server,
            'axfr_zone' => $this->axfr_zone,
            'axfr_tsig_key_id' => $this->axfr_tsig_key_id,
            'action' => $this->action,
        ];
    }
}
