<?php

declare(strict_types=1);

namespace Modules\Filtering\Http\Resources;

use Illuminate\Http\Request;
use Illuminate\Http\Resources\Json\JsonResource;
use Modules\Filtering\Models\FilterRule;

/**
 * @mixin FilterRule
 */
final class RuleResource extends JsonResource
{
    /**
     * @return array<string, mixed>
     */
    public function toArray(Request $request): array
    {
        return [
            'id' => $this->id,
            'policy_id' => $this->policy_id,
            'action' => $this->action->value,
            'match_type' => $this->match_type->value,
            'pattern' => $this->pattern,
            'comment' => $this->comment,
            'enabled' => $this->enabled,
        ];
    }
}
