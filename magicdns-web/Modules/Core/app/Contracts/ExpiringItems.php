<?php

declare(strict_types=1);

namespace Modules\Core\Contracts;

use Carbon\CarbonInterface;

/**
 * Keys and certificates that expire or are due for rotation, for the `expiring` notification (docs/16 C39,
 * NotifyExpiringCommand). Each module tags its implementation with self::TAG (Nodes: TLS certificates; Zones: DNSSEC
 * keys and TSIG keys).
 */
interface ExpiringItems
{
    public const string TAG = 'magicdns.expiring';

    /**
     * Items whose expiry/rotation date falls inside [$from, $to].
     *
     * @return list<array{key: string, title: string, expires_at: CarbonInterface, url: string}>
     */
    public function between(CarbonInterface $from, CarbonInterface $to): array;
}
