<?php

declare(strict_types=1);

namespace Modules\Drivers\Engines\Unbound;

use Modules\Drivers\Support\DriverConnection;
use Modules\Drivers\Support\DriverException;

/**
 * Transport of `unbound-control` commands (one command per call, output as text). Bound to UnboundTlsControl; tests
 * bind a fake.
 */
interface UnboundControl
{
    /**
     * @throws DriverException connection/TLS failure, or an `error …` answer
     */
    public function run(DriverConnection $connection, string $command): string;
}
