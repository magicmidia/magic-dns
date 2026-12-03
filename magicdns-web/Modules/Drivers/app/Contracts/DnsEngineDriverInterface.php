<?php

declare(strict_types=1);

namespace Modules\Drivers\Contracts;

use Modules\Drivers\Data\ConnectionTestResult;
use Modules\Drivers\Data\CredentialField;
use Modules\Drivers\Data\DriverCapabilitiesDTO;
use Modules\Drivers\Data\NodeHealthDTO;
use Modules\Drivers\Support\DriverConnection;
use Modules\Drivers\Support\DriverException;

/**
 * Every engine (docs/02 §4.1, docs/13 §1). Built by DriverManager with a DriverConnection (constructor argument
 * `$connection`; other constructor dependencies come from the container). Writes live in the segregated interfaces.
 */
interface DnsEngineDriverInterface
{
    /** driver_type: magic-dns, powerdns-auth, powerdns-recursor, bind9, adguard, pihole, unbound, generic-rfc */
    public function key(): string;

    public function capabilities(): DriverCapabilitiesDTO;

    /**
     * Connection form of wizard step 2 (endpoint + credentials), declared by the engine.
     *
     * @return list<CredentialField>
     */
    public function credentialFields(): array;

    /** Never throws: failures come back as `ok: false`. */
    public function testConnection(): ConnectionTestResult;

    /** @throws DriverException */
    public function getHealthMetrics(): NodeHealthDTO;

    /**
     * @param  string|null  $domain  absolute FQDN; null = whole cache
     *
     * @throws DriverException
     */
    public function flushCache(?string $domain = null): bool;

    public function connection(): DriverConnection;
}
