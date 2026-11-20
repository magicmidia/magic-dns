<?php

declare(strict_types=1);

namespace Modules\Drivers\Support;

use RuntimeException;

/**
 * Engine failure with a message safe to show and store (`node_zone_sync.last_error`): never credentials or bodies
 * with secrets. `retryable: false` = retrying cannot help (refused write, unsupported zone).
 */
final class DriverException extends RuntimeException
{
    public function __construct(string $message, public readonly bool $retryable = true)
    {
        parent::__construct($message);
    }

    public static function readOnly(string $syncMode): self
    {
        return new self(__('Writes are disabled for nodes in :mode mode.', ['mode' => $syncMode]), retryable: false);
    }
}
