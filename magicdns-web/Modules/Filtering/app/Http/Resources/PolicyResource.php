<?php

declare(strict_types=1);

namespace Modules\Filtering\Http\Resources;

use Illuminate\Http\Request;
use Illuminate\Http\Resources\Json\JsonResource;
use Modules\Filtering\Models\FilterPolicy;

/**
 * @mixin FilterPolicy
 */
final class PolicyResource extends JsonResource
{
    /**
     * @return array<string, mixed>
     */
    public function toArray(Request $request): array
    {
        return [
            'id' => $this->id,
            'name' => $this->name,
            'priority' => $this->priority,
            'target_cidrs_v4' => $this->target_cidrs_v4,
            'target_cidrs_v6' => $this->target_cidrs_v6,
            'target_macs' => $this->target_macs,
            'target_client_ids' => $this->target_client_ids,
            'block_mode' => $this->block_mode->value,
            'custom_block_ipv4' => $this->custom_block_ipv4,
            'custom_block_ipv6' => $this->custom_block_ipv6,
            'safe_search_enabled' => $this->safe_search_enabled,
            'blocked_services' => $this->blocked_services,
            'blocklist_ids' => $this->blocklist_ids,
            'schedule' => $this->schedule,
            'enabled' => $this->enabled,
            'log_mode' => $this->log_mode->value,
            'updated_at' => $this->updated_at?->toIso8601ZuluString(),
        ];
    }
}
