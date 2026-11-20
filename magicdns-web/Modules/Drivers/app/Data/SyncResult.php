<?php

declare(strict_types=1);

namespace Modules\Drivers\Data;

use Spatie\LaravelData\Data;

/**
 * Outcome of a write. `ok: false` = the engine refused it for good (no retry); transport/HTTP errors throw DriverException.
 */
class SyncResult extends Data
{
    /**
     * @param  array{ds?: list<string>, warnings?: list<string>}  $details  e.g. `ds` from enableDnssec (shown on the node
     *                                                                      page); `warnings` = what the engine could not map (the write still succeeded)
     */
    public function __construct(
        public bool $ok,
        public string $message = '',
        public ?int $serial = null,
        public int $changes = 0,
        public array $details = [],
    ) {}

    /**
     * Successful write of $changes items; warnings go to the message and to `details.warnings`.
     *
     * @param  list<string>  $warnings
     */
    public static function applied(int $changes, array $warnings = []): self
    {
        $message = $changes === 0 ? __('Already up to date.') : __(':count changes applied.', ['count' => (string) $changes]);

        return new self(
            ok: true,
            message: trim($message.' '.implode(' ', $warnings)),
            changes: $changes,
            details: $warnings === [] ? [] : ['warnings' => array_values(array_unique($warnings))],
        );
    }
}
