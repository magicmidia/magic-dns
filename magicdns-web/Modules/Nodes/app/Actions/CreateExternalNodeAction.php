<?php

declare(strict_types=1);

namespace Modules\Nodes\Actions;

use Modules\Drivers\Data\CredentialField;
use Modules\Drivers\Support\DriverManager;
use Modules\Nodes\Jobs\PollDriverHealthJob;
use Modules\Nodes\Models\Node;
use SensitiveParameter;

/**
 * External node from the Tela 4 wizard or POST /api/v1/nodes (docs/13 §2). Input already validated by
 * StoreExternalNodeRequest. Starts `pending`; the first health poll brings it online.
 */
final readonly class CreateExternalNodeAction
{
    public function __construct(private DriverManager $drivers) {}

    /**
     * @param  array{name: string, cluster_id?: string|null, driver_type: string, sync_mode: string, endpoint?: string|null, credentials?: array<string, mixed>}  $data
     */
    public function handle(#[SensitiveParameter] array $data): Node
    {
        $node = $this->make($data);
        $node->save();

        PollDriverHealthJob::dispatch($node->id);

        return $node;
    }

    /**
     * The node, unsaved (the setup wizard tests the connection before anything is stored).
     *
     * @param  array{name: string, cluster_id?: string|null, driver_type: string, sync_mode: string, endpoint?: string|null, credentials?: array<string, mixed>}  $data
     */
    public function make(#[SensitiveParameter] array $data): Node
    {
        $credentials = [];
        foreach ($this->drivers->definition($data['driver_type'])->credentialFields() as $field) {
            if ($field->name === 'endpoint') {
                continue;
            }

            $value = $data['credentials'][$field->name] ?? null;
            $value = $value === null || $value === '' ? $field->default : $value;
            if ($value !== null) {
                $credentials[$field->name] = self::cast($field, $value);
            }
        }

        return Node::query()->make([
            'name' => $data['name'],
            'cluster_id' => $data['cluster_id'] ?? null,
            'role' => 'external',
            'driver_type' => $data['driver_type'],
            'sync_mode' => $data['sync_mode'],
            'endpoint' => isset($data['endpoint']) ? rtrim($data['endpoint'], '/') : null,
            'credentials_encrypted' => $credentials,
        ]);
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
