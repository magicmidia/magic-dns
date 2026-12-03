<?php

declare(strict_types=1);

namespace Modules\Core\Contracts;

use App\Models\User;
use Illuminate\Validation\ValidationException;

/**
 * "Servidor DNS" step of the setup wizard (docs/16 M-SETUP), external driver option: implemented by Nodes with the
 * driver form, connection test and zone import the Drivers screen uses. `$input` = name, driver_type, sync_mode,
 * endpoint, credentials (the Drivers screen's fields).
 */
interface SetupDnsServer
{
    /**
     * External drivers that can be added, with their credential form.
     *
     * @return list<array{key: string, fields: list<array<string, mixed>>}>
     */
    public function drivers(): array;

    /**
     * Connection test of an unsaved node, plus the zones an import would bring (null when the driver cannot import).
     *
     * @param  array<string, mixed>  $input
     * @return array{ok: bool, version: string|null, message: string, latency_ms: int|null, zones: list<array{name: string, records: int, exists: bool}>|null}
     *
     * @throws ValidationException
     */
    public function test(array $input): array;

    /**
     * Saves the node and, when asked, imports every zone it serves (not linked). Returns the installation task.
     *
     * @param  array<string, mixed>  $input
     * @return array{status: 'done'|'failed', imported: int, error: string|null}
     *
     * @throws ValidationException
     */
    public function create(array $input, User $actor, bool $import): array;

    /**
     * "Nó magic-dnsd" option: a registration token (Topology's flow) and the install command that uses it.
     *
     * @return array{install_command: string, expires_at: string}
     */
    public function registerNode(User $actor): array;
}
