<?php

declare(strict_types=1);

namespace Modules\Drivers\Data;

use Spatie\LaravelData\Data;

/**
 * Query logs read from an external engine (capability `query_logs`, docs/16 C15), oldest first. `cursor` is opaque
 * to the Control Plane: stored per node and given back on the next call (null = nothing read yet).
 *
 * @phpstan-type ExternalQueryLog array{logged_at: string, client_ip: string|null, qname: string, qtype: string, rcode: string, protocol: string, source: string, latency_us: int, matched_rule: string|null, answers: list<string>, ede_code: int|null}
 */
class QueryLogPage extends Data
{
    /**
     * @param  list<ExternalQueryLog>  $rows  `logged_at` ISO-8601 UTC with microseconds, `qname` absolute, source
     *                                        cache | upstream | blocked | rewrite
     */
    public function __construct(
        public array $rows = [],
        public ?string $cursor = null,
    ) {}
}
