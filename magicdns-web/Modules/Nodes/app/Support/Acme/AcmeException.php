<?php

declare(strict_types=1);

namespace Modules\Nodes\Support\Acme;

use RuntimeException;

/**
 * ACME failure with a user-facing message (stored in tls_certificates.last_error).
 */
final class AcmeException extends RuntimeException
{
    /**
     * @param  array<string, mixed>  $problem  RFC 7807 problem document, when the CA sent one
     */
    public static function fromProblem(string $what, array $problem, int $status): self
    {
        $detail = is_string($problem['detail'] ?? null) ? $problem['detail'] : 'HTTP '.$status;
        $type = is_string($problem['type'] ?? null) ? ' ('.$problem['type'].')' : '';

        return new self("{$what}: {$detail}{$type}");
    }
}
