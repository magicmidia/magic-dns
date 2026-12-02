<?php

declare(strict_types=1);

namespace Modules\Nodes\Actions;

use Illuminate\Validation\ValidationException;
use Modules\Drivers\Data\CredentialField;
use Modules\Drivers\Support\DriverException;
use Modules\Drivers\Support\DriverManager;
use Modules\Nodes\Models\Node;
use Modules\Nodes\Support\NodeDriver;
use SensitiveParameter;

/**
 * Edits an external node (docs/16 C13): name, endpoint, cluster, sync mode and credentials. A blank secret field
 * (password, textarea) keeps the stored value; the connection is tested with the new values before saving and a
 * failure is a 422 on `endpoint` unless `$force`.
 */
final readonly class UpdateExternalNodeAction
{
    public const array SECRET_TYPES = ['password', 'textarea'];

    public function __construct(private DriverManager $drivers, private NodeDriver $nodeDriver) {}

    /**
     * @param  array{name?: string, cluster_id?: string|null, sync_mode?: string, endpoint?: string|null, credentials?: array<string, mixed>}  $data
     *
     * @throws ValidationException
     */
    public function handle(Node $node, #[SensitiveParameter] array $data, bool $force = false): Node
    {
        $credentials = $node->credentials_encrypted ?? [];
        foreach ($this->drivers->definition($node->driver_type)->credentialFields() as $field) {
            if ($field->name === 'endpoint' || ! array_key_exists($field->name, $data['credentials'] ?? [])) {
                continue;
            }

            $value = $data['credentials'][$field->name];
            if ($value === null || $value === '') {
                if (in_array($field->type, self::SECRET_TYPES, true)) {
                    continue;
                }
                $value = $field->default;
            }
            if ($value === null) {
                unset($credentials[$field->name]);
            } else {
                $credentials[$field->name] = self::cast($field, $value);
            }
        }

        $node->fill(array_filter([
            'name' => $data['name'] ?? null,
            'sync_mode' => $data['sync_mode'] ?? null,
        ], fn (mixed $v): bool => $v !== null));
        if (array_key_exists('cluster_id', $data)) {
            $node->cluster_id = $data['cluster_id'];
        }
        if (array_key_exists('endpoint', $data)) {
            $node->endpoint = $data['endpoint'] === null ? null : rtrim($data['endpoint'], '/');
        }
        $node->credentials_encrypted = $credentials;

        if (! $force) {
            try {
                $result = $this->nodeDriver->for($node)->testConnection();
                $error = $result->ok ? null : $result->message;
            } catch (DriverException $e) {
                $error = $e->getMessage();
            }
            if ($error !== null) {
                $node->refresh();
                throw ValidationException::withMessages(['endpoint' => __('Connection test failed: :error', ['error' => $error])]);
            }
        }

        $node->save();

        return $node;
    }

    private static function cast(CredentialField $field, #[SensitiveParameter] mixed $value): string|int|bool
    {
        return match ($field->type) {
            'checkbox' => filter_var($value, FILTER_VALIDATE_BOOLEAN),
            'number' => (int) $value,
            default => (string) $value,
        };
    }
}
