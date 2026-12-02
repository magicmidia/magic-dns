<?php

declare(strict_types=1);

namespace Modules\Nodes\Support;

use Modules\Drivers\Support\DriverException;
use Modules\Drivers\Support\DriverManager;
use Modules\Filtering\Contracts\RpzConsumers;
use Modules\Nodes\Models\Node;

/**
 * External nodes with `rpz_source_node` whose driver filters with it (BIND9, PowerDNS Recursor; docs/16 C8). Address:
 * `bind_address`, else the node's IPv4/IPv6, else the endpoint host when it is an IP.
 */
final readonly class EloquentRpzConsumers implements RpzConsumers
{
    public function __construct(private DriverManager $drivers) {}

    public function addresses(): array
    {
        $addresses = [];
        foreach (Node::query()->external()->get() as $node) {
            $credentials = $node->credentials_encrypted ?? [];
            if (trim((string) ($credentials['rpz_source_node'] ?? '')) === '' || ! $this->filters($node)) {
                continue;
            }

            $host = trim((string) parse_url((string) $node->endpoint, PHP_URL_HOST), '[]');
            foreach ([trim((string) ($credentials['bind_address'] ?? '')), (string) $node->ipv4, (string) $node->ipv6, $host] as $candidate) {
                if (filter_var($candidate, FILTER_VALIDATE_IP) !== false) {
                    $addresses[] = $candidate;

                    break;
                }
            }
        }

        $addresses = array_values(array_unique($addresses));
        sort($addresses);

        return $addresses;
    }

    private function filters(Node $node): bool
    {
        try {
            return $this->drivers->available($node->driver_type)
                && $this->drivers->for(NodeDriver::connection($node))->capabilities()->filtering();
        } catch (DriverException) {
            return false;
        }
    }
}
