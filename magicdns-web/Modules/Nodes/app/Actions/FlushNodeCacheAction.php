<?php

declare(strict_types=1);

namespace Modules\Nodes\Actions;

use Illuminate\Validation\ValidationException;
use Modules\Drivers\Support\DriverException;
use Modules\Nodes\Models\Node;
use Modules\Nodes\Support\NodeDriver;
use Modules\Zones\Support\DomainName;

/**
 * Through the node's driver (capability `cache_flush`): magic-dnsd gets the NATS command relayed by the gateway
 * (docs/07 §3); external engines are called right away. Allowed in every sync mode (docs/13 §2).
 */
final readonly class FlushNodeCacheAction
{
    public function __construct(private NodeDriver $nodeDriver) {}

    /**
     * @param  string|null  $domain  flush only this name; null flushes the whole cache
     *
     * @throws ValidationException invalid domain, driver without cache flush, or engine failure
     */
    public function handle(Node $node, ?string $domain = null): void
    {
        $fqdn = $domain === null ? null : DomainName::absolute($domain);

        if ($domain !== null && $fqdn === null) {
            throw ValidationException::withMessages(['domain' => __('Invalid domain name.')]);
        }

        try {
            $driver = $this->nodeDriver->for($node);
            if (! $driver->capabilities()->cache_flush) {
                throw ValidationException::withMessages(['domain' => __('This driver cannot flush its cache.')]);
            }
            $driver->flushCache($fqdn);
        } catch (DriverException $e) {
            throw ValidationException::withMessages(['domain' => __('Cache flush failed: :error', ['error' => $e->getMessage()])]);
        }

        activity()->performedOn($node)->withProperties(['domain' => $fqdn])->log('cache flush requested');
    }
}
