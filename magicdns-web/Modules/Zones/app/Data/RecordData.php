<?php

declare(strict_types=1);

namespace Modules\Zones\Data;

use Modules\Zones\Enums\RecordType;
use Spatie\LaravelData\Attributes\Validation\Max;
use Spatie\LaravelData\Data;

/**
 * Record input. Syntax/RFC checks live in RfcRecordValidator; here only shape and types.
 */
class RecordData extends Data
{
    public function __construct(
        public RecordType $type,
        #[Max(255)]
        public string $name,
        #[Max(4096)]
        public string $content,
        public int $ttl = 300,
        public ?int $priority = null,
        public bool $disabled = false,
        #[Max(255)]
        public ?string $comment = null,
        /** A/AAAA: true = create/update the PTR, false = remove it, null = keep the linked PTR in step (docs/14 §3). */
        public ?bool $ptr = null,
        /** Zone with manual publication (docs/16 C34): true = publish this change now, else it stays pending. */
        public bool $publish_now = false,
    ) {}
}
