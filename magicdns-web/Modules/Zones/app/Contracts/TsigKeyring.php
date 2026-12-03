<?php

declare(strict_types=1);

namespace Modules\Zones\Contracts;

/**
 * TSIG keys MagicDNS owns for its own transfers (the RPZ export, docs/16 C8), for other modules.
 */
interface TsigKeyring
{
    /**
     * The key named $name (created with a random secret when missing, listed with the other TSIG keys).
     *
     * @return array{name: string, algorithm: string, secret: string} name absolute, secret base64
     */
    public function ensure(string $name): array;
}
