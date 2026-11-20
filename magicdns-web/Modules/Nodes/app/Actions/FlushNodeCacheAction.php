<?php

declare(strict_types=1);

namespace Modules\Nodes\Actions;

use Illuminate\Support\Facades\DB;
use Illuminate\Validation\ValidationException;
use Modules\Nodes\Models\Node;
use Modules\Zones\Support\DomainName;

/**
 * Same channel as ForceNodeResyncAction; the gateway relays it over NATS (docs/07 §3).
 */
final class FlushNodeCacheAction
{
    /**
     * @param  string|null  $domain  flush only this name; null flushes the whole cache
     */
    public function handle(Node $node, ?string $domain = null): void
    {
        $fqdn = $domain === null ? null : DomainName::absolute($domain);

        if ($domain !== null && $fqdn === null) {
            throw ValidationException::withMessages(['domain' => __('Invalid domain name.')]);
        }

        DB::select('SELECT pg_notify(?, ?)', [
            'magicdns_node_command',
            json_encode(['node_id' => $node->id, 'command' => 'cache_flush', 'domain' => $fqdn], JSON_THROW_ON_ERROR),
        ]);

        activity()->performedOn($node)->withProperties(['domain' => $fqdn])->log('cache flush requested');
    }
}
