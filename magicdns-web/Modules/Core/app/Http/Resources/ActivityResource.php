<?php

declare(strict_types=1);

namespace Modules\Core\Http\Resources;

use Illuminate\Http\Request;
use Illuminate\Http\Resources\Json\JsonResource;
use Modules\Core\Models\Activity;
use Modules\Core\Support\AuditLog;

/**
 * One audit entry (docs/08). `subject.type` is the model basename; `changes` = old → new per field.
 *
 * @mixin Activity
 */
final class ActivityResource extends JsonResource
{
    /**
     * @return array{id: string, log_name: string|null, description: string, event: string|null, subject: array{type: string, id: string|null}|null, causer: array{id: string, name: string|null}|null, changes: list<array{field: string|null, old: mixed, new: mixed}>, properties: array<string, mixed>, created_at: string|null}
     */
    public function toArray(Request $request): array
    {
        $properties = $this->properties?->except(['old', 'new'])->all() ?? [];

        return [
            'id' => (string) $this->id,
            'log_name' => $this->log_name,
            'description' => $this->description,
            'event' => $this->event,
            'subject' => $this->subject_type === null ? null : ['type' => class_basename($this->subject_type), 'id' => $this->subject_id === null ? null : (string) $this->subject_id],
            'causer' => $this->causer_id === null ? null : ['id' => (string) $this->causer_id, 'name' => $this->causer?->getAttribute('name')],
            'changes' => AuditLog::changes($this->resource),
            'properties' => $properties,
            'created_at' => $this->created_at?->toIso8601ZuluString(),
        ];
    }
}
