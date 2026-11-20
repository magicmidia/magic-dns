<?php

declare(strict_types=1);

namespace Modules\Zones\Contracts;

use DomainException;

/**
 * ACME DNS-01 TXT records (docs/12 §5) for other modules: each call publishes a new zone revision.
 */
interface ChallengeRecords
{
    /**
     * Adds TXT `_acme-challenge.<domain>.` = $value in the native zone that contains $domain (longest match).
     *
     * @return array{zone_id: string, serial: int} the revision the nodes must reach before the CA checks
     *
     * @throws DomainException when no native zone contains the domain
     */
    public function put(string $domain, string $value): array;

    /**
     * Removes that TXT (no-op when already gone).
     */
    public function remove(string $domain, string $value): void;
}
