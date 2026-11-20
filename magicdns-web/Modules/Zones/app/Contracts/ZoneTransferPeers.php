<?php

declare(strict_types=1);

namespace Modules\Zones\Contracts;

use Illuminate\Validation\ValidationException;
use SensitiveParameter;

/**
 * Secondary servers that pull a native zone from the magic-dnsd nodes (BIND9 hidden master, docs/13 §3), for other
 * modules. Goes through UpdateZoneTransferAction, so a change publishes a new revision; no change = no revision.
 */
interface ZoneTransferPeers
{
    /**
     * Adds the peer to the zone's `transfer_allow` (/32 or /128) and `also_notify`, with this TSIG key as the zone's
     * transfer key. The key is created in MagicDNS when missing; an existing key must have the same secret.
     *
     * @param  string  $peer  IP, IP:port or [IPv6]:port (the port only matters for NOTIFY)
     * @param  string  $tsigSecret  base64
     * @return bool whether the settings changed
     *
     * @throws ValidationException unknown or non-native zone, invalid peer, or the zone already uses another TSIG key
     */
    public function grant(string $zoneName, string $peer, string $tsigName, string $tsigAlgorithm, #[SensitiveParameter] string $tsigSecret): bool;

    /**
     * Removes the peer from `transfer_allow`/`also_notify` (the TSIG key stays). A missing zone is not an error.
     *
     * @return bool whether the settings changed
     */
    public function revoke(string $zoneName, string $peer): bool;
}
