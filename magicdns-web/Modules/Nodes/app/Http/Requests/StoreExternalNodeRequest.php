<?php

declare(strict_types=1);

namespace Modules\Nodes\Http\Requests;

use Closure;
use Illuminate\Foundation\Http\FormRequest;
use Illuminate\Validation\Rule;
use Modules\Drivers\Support\DriverConnection;
use Modules\Drivers\Support\DriverManager;
use Modules\Nodes\Models\Node;

/**
 * External node: name/cluster/mode plus the form the chosen driver declares (endpoint + credentials). Authorization
 * (NodePolicy::register on the cluster) is in the controllers.
 */
final class StoreExternalNodeRequest extends FormRequest
{
    /**
     * @return array<string, mixed>
     */
    public function rules(DriverManager $drivers): array
    {
        $type = (string) $this->input('driver_type');
        $external = $type !== DriverManager::NATIVE && $drivers->available($type);

        $rules = [
            'name' => ['required', 'string', 'max:100', 'regex:'.Node::NAME_PATTERN, 'unique:nodes,name'],
            'cluster_id' => ['nullable', 'string', 'exists:clusters,id'],
            // magic-dns registers with a token; unavailable engines (catalog placeholders) cannot be added.
            'driver_type' => ['required', 'string', fn (string $attribute, mixed $value, Closure $fail) => $external ? null : $fail(__('This driver cannot be added here.'))],
            'sync_mode' => ['required', Rule::in([DriverConnection::MANAGED, DriverConnection::IMPORT_ONLY, DriverConnection::MONITOR_ONLY])],
            'credentials' => ['nullable', 'array'],
        ];

        if ($external) {
            foreach ($drivers->definition($type)->credentialFields() as $field) {
                $rules[$field->name === 'endpoint' ? 'endpoint' : "credentials.{$field->name}"] = $field->rules();
            }
        }

        return $rules;
    }

    /**
     * @return array<string, string>
     */
    public function attributes(): array
    {
        $drivers = app(DriverManager::class);
        $type = (string) $this->input('driver_type');

        if ($type === DriverManager::NATIVE || ! $drivers->available($type)) {
            return [];
        }

        $names = [];
        foreach ($drivers->definition($type)->credentialFields() as $field) {
            $names[$field->name === 'endpoint' ? 'endpoint' : "credentials.{$field->name}"] = __($field->label);
        }

        return $names;
    }
}
