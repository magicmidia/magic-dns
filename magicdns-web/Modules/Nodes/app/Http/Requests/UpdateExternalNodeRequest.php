<?php

declare(strict_types=1);

namespace Modules\Nodes\Http\Requests;

use Illuminate\Foundation\Http\FormRequest;
use Illuminate\Validation\Rule;
use Modules\Drivers\Support\DriverConnection;
use Modules\Drivers\Support\DriverManager;
use Modules\Nodes\Actions\UpdateExternalNodeAction;
use Modules\Nodes\Models\Node;

/**
 * Edit of an external node (docs/16 C13): every field optional; secret credentials may be blank (= keep). The
 * driver type is fixed. Authorization (manage on the node, register on a new cluster) is in the controllers.
 */
final class UpdateExternalNodeRequest extends FormRequest
{
    /**
     * @return array<string, mixed>
     */
    public function rules(DriverManager $drivers): array
    {
        /** @var Node $node */
        $node = $this->route('node');

        $rules = [
            'name' => ['sometimes', 'required', 'string', 'max:100', 'regex:'.Node::NAME_PATTERN, Rule::unique('nodes', 'name')->ignore($node->id)],
            'cluster_id' => ['sometimes', 'nullable', 'string', 'exists:clusters,id'],
            'sync_mode' => ['sometimes', 'required', Rule::in([DriverConnection::MANAGED, DriverConnection::IMPORT_ONLY, DriverConnection::MONITOR_ONLY])],
            'credentials' => ['sometimes', 'array'],
            'force' => ['sometimes', 'boolean'],
        ];

        if ($drivers->available($node->driver_type)) {
            foreach ($drivers->definition($node->driver_type)->credentialFields() as $field) {
                $fieldRules = $field->rules();
                if (in_array($field->type, UpdateExternalNodeAction::SECRET_TYPES, true)) {
                    $fieldRules = array_map(fn (mixed $r): mixed => $r === 'required' ? 'nullable' : $r, $fieldRules);
                }
                $rules[$field->name === 'endpoint' ? 'endpoint' : "credentials.{$field->name}"] = ['sometimes', ...$fieldRules];
            }
        }

        return $rules;
    }
}
