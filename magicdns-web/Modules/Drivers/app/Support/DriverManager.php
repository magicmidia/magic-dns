<?php

declare(strict_types=1);

namespace Modules\Drivers\Support;

use Illuminate\Contracts\Container\Container;
use Modules\Drivers\Contracts\AuthoritativeDriverInterface;
use Modules\Drivers\Contracts\DnsEngineDriverInterface;
use Modules\Drivers\Contracts\ForwardingDriverInterface;
use Modules\Drivers\Data\CredentialField;

/**
 * Engine factory keyed by driver_type (registry in Modules/Drivers/config/config.php). Also the single write guard:
 * `for(..., write: true)` refuses nodes that are not `managed` (import_only/monitor_only never write, docs/13 §2).
 *
 * @phpstan-type CatalogEntry array{key: string, available: bool, native: bool, capabilities: array<string, bool>|null, fields: list<array<string, mixed>>}
 */
final readonly class DriverManager
{
    /** The magic-dnsd daemon: synced by the gateway/NATS (ADR-010), not by driver jobs. */
    public const string NATIVE = 'magic-dns';

    public function __construct(private Container $container) {}

    /**
     * @throws DriverException unknown/unavailable driver, or a write on a non-managed node
     */
    public function for(DriverConnection $connection, bool $write = false): DnsEngineDriverInterface
    {
        $class = $this->registry()[$connection->driverType] ?? null;

        if ($class === null) {
            throw new DriverException(__('Driver :type is not available.', ['type' => $connection->driverType]), retryable: false);
        }

        if ($write && $connection->syncMode !== DriverConnection::MANAGED) {
            throw DriverException::readOnly($connection->syncMode);
        }

        /** @var DnsEngineDriverInterface */
        return $this->container->make($class, ['connection' => $connection]);
    }

    public function available(string $driverType): bool
    {
        return ($this->registry()[$driverType] ?? null) !== null;
    }

    /**
     * Engine without a node, to read its capabilities and form.
     */
    public function definition(string $driverType): DnsEngineDriverInterface
    {
        return $this->for(DriverConnection::blank($driverType));
    }

    /**
     * Whether a zone of $zoneType can be linked to (pushed to) a node of this driver.
     */
    public function supportsZoneType(DnsEngineDriverInterface $driver, string $zoneType): bool
    {
        $capabilities = $driver->capabilities();

        return match ($zoneType) {
            'forward', 'stub' => $driver instanceof ForwardingDriverInterface && $capabilities->forward_zones,
            'native' => $driver instanceof AuthoritativeDriverInterface && ($capabilities->zones || $capabilities->rewrites),
            default => false,
        };
    }

    /**
     * Tela 4 cards: every registered key, available or not.
     *
     * @return list<CatalogEntry>
     */
    public function catalog(): array
    {
        $entries = [];

        foreach (array_keys($this->registry()) as $key) {
            $driver = $this->available($key) ? $this->definition($key) : null;
            $entries[] = [
                'key' => $key,
                'available' => $driver !== null,
                'native' => $key === self::NATIVE,
                'capabilities' => $driver?->capabilities()->toArray(),
                'fields' => $driver === null ? [] : array_map(fn (CredentialField $f): array => $f->toArray(), $driver->credentialFields()),
            ];
        }

        return $entries;
    }

    /**
     * @return array<string, class-string<DnsEngineDriverInterface>|null>
     */
    private function registry(): array
    {
        /** @var array<string, class-string<DnsEngineDriverInterface>|null> */
        return (array) config('drivers.engines', []);
    }
}
