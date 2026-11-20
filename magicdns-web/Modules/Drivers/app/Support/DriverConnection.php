<?php

declare(strict_types=1);

namespace Modules\Drivers\Support;

use SensitiveParameter;

/**
 * What an engine needs to reach one node. Built by the Nodes module from its row, so engines never touch Eloquent.
 * `credentials` never reaches logs: hidden from var_dump/print_r and stack-trace arguments.
 *
 * @phpstan-type NodeState array{status?: string, version?: string|null, last_heartbeat_at?: string|null, cache_stats?: array<string, mixed>|null}
 */
final readonly class DriverConnection
{
    public const string MANAGED = 'managed';

    public const string IMPORT_ONLY = 'import_only';

    public const string MONITOR_ONLY = 'monitor_only';

    /**
     * @param  array<string, mixed>  $credentials  form fields except `endpoint` (CredentialField)
     * @param  NodeState  $state  what the Control Plane already knows (heartbeat of native nodes)
     */
    public function __construct(
        public string $driverType,
        public ?string $nodeId = null,
        public ?string $endpoint = null,
        #[SensitiveParameter] public array $credentials = [],
        public string $syncMode = self::MANAGED,
        public array $state = [],
    ) {}

    /**
     * No node yet: the catalog only reads key(), capabilities() and credentialFields().
     */
    public static function blank(string $driverType): self
    {
        return new self($driverType);
    }

    public function credential(string $name, mixed $default = null): mixed
    {
        return $this->credentials[$name] ?? $default;
    }

    /**
     * @return array<string, mixed>
     */
    public function __debugInfo(): array
    {
        return ['driverType' => $this->driverType, 'nodeId' => $this->nodeId, 'endpoint' => $this->endpoint, 'syncMode' => $this->syncMode, 'credentials' => '[hidden]'];
    }
}
