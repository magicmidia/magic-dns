<?php

declare(strict_types=1);

namespace Modules\Filtering\Contracts;

/**
 * Read access to the compiled filter bundle (docs/10 §3) for other modules (external filtering drivers).
 */
interface FilterBundles
{
    /**
     * Latest revision plus the source of each blocklist it references (external engines download lists by URL).
     *
     * @return array{revision: int, bundle: array<string, mixed>, blocklists: list<array{id: string, name: string, url: string, sha256: string, entries: int}>}|null
     */
    public function current(): ?array;
}
