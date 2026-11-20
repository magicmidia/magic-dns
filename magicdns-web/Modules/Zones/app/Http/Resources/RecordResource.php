<?php

declare(strict_types=1);

namespace Modules\Zones\Http\Resources;

use Illuminate\Http\Request;
use Illuminate\Http\Resources\Json\JsonResource;
use Modules\Zones\Models\Record;

/**
 * @mixin Record
 */
final class RecordResource extends JsonResource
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
            'content' => $this->content,
            'ttl' => $this->ttl,
            'priority' => $this->priority,
            'disabled' => $this->disabled,
            'comment' => $this->comment,
        ];
    }
}
