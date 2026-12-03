<?php

declare(strict_types=1);

namespace Modules\Nodes\Support;

use App\Models\User;
use Illuminate\Support\Facades\Validator;
use Illuminate\Validation\ValidationException;
use Modules\Core\Contracts\SetupDnsServer;
use Modules\Drivers\Support\DriverException;
use Modules\Drivers\Support\DriverManager;
use Modules\Nodes\Actions\CreateExternalNodeAction;
use Modules\Nodes\Actions\ImportNodeZonesAction;
use Modules\Nodes\Actions\IssueRegistrationTokenAction;
use Modules\Nodes\Http\Controllers\DriverController;
use Modules\Nodes\Http\Controllers\InstallController;
use Modules\Nodes\Http\Requests\StoreExternalNodeRequest;
use SensitiveParameter;

/**
 * Setup wizard "Servidor DNS" step (docs/16 M-SETUP): the Drivers screen's validation, connection test and zone
 * import, on the node the wizard is about to add.
 */
final readonly class SetupExternalNode implements SetupDnsServer
{
    public function __construct(
        private DriverManager $drivers,
        private NodeDriver $nodeDriver,
        private CreateExternalNodeAction $createNode,
        private ImportNodeZonesAction $importZones,
        private IssueRegistrationTokenAction $issueToken,
    ) {}

    public function drivers(): array
    {
        $entries = [];
        foreach ($this->drivers->catalog() as $entry) {
            if ($entry['available'] && ! $entry['native']) {
                $entries[] = ['key' => $entry['key'], 'fields' => $entry['fields']];
            }
        }

        return $entries;
    }

    public function test(#[SensitiveParameter] array $input): array
    {
        $node = $this->createNode->make($this->validated($input));
        $result = DriverController::runTest($node, $this->nodeDriver);

        $zones = null;
        if ($result['ok']) {
            try {
                $zones = array_map(fn (array $z): array => ['name' => $z['name'], 'records' => $z['records'], 'exists' => $z['exists']], $this->importZones->preview($node));
            } catch (DriverException|ValidationException) {
                // Driver without import, or the listing failed: the node can still be added.
            }
        }

        return ['ok' => $result['ok'], 'version' => $result['version'], 'message' => $result['message'], 'latency_ms' => $result['latency_ms'], 'zones' => $zones];
    }

    public function create(#[SensitiveParameter] array $input, User $actor, bool $import): array
    {
        $node = $this->createNode->handle($this->validated($input));

        if (! $import) {
            return ['status' => 'done', 'imported' => 0, 'error' => null];
        }

        try {
            $outcome = $this->importZones->handle($node, null, false, $actor->id);
        } catch (DriverException|ValidationException $e) {
            return ['status' => 'failed', 'imported' => 0, 'error' => $e->getMessage()];
        }

        return ['status' => 'done', 'imported' => count($outcome['created']), 'error' => null];
    }

    public function registerNode(User $actor): array
    {
        $registration = $this->issueToken->handle(null, null, $actor->id);

        return ['install_command' => InstallController::command($registration['token']), 'expires_at' => $registration['expires_at']->toIso8601String()];
    }

    /**
     * @param  array<string, mixed>  $input
     * @return array{name: string, cluster_id?: string|null, driver_type: string, sync_mode: string, endpoint?: string|null, credentials?: array<string, mixed>}
     *
     * @throws ValidationException
     */
    private function validated(#[SensitiveParameter] array $input): array
    {
        $request = StoreExternalNodeRequest::create('/', 'POST', $input);

        /** @var array{name: string, cluster_id?: string|null, driver_type: string, sync_mode: string, endpoint?: string|null, credentials?: array<string, mixed>} */
        return Validator::make($input, $request->rules($this->drivers), [], $request->attributes())->validate();
    }
}
