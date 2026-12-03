<?php

declare(strict_types=1);

namespace Modules\Nodes\Actions;

use Illuminate\Support\Facades\DB;
use Illuminate\Support\Str;
use Modules\Drivers\Contracts\AuthoritativeDriverInterface;
use Modules\Drivers\Contracts\ForwardingDriverInterface;
use Modules\Drivers\Data\ZoneDTO;
use Modules\Drivers\Support\DriverException;
use Modules\Drivers\Support\DriverManager;
use Modules\Nodes\Enums\SyncStatus;
use Modules\Nodes\Models\Node;
use Modules\Nodes\Models\NodeZoneSync;
use Modules\Nodes\Support\NodeDriver;

/**
 * Converges one linked zone on an external node to its latest published revision (docs/13 §2), read when the job runs
 * (never the revision current at dispatch). Idempotent: a link already synced at that serial is skipped unless $force;
 * the engines diff before writing. `synced_serial` only moves forward.
 */
final readonly class PushZoneToDriverAction
{
    public function __construct(private NodeDriver $nodeDriver, private DriverManager $drivers) {}

    /**
     * @throws DriverException
     */
    public function handle(Node $node, string $zoneId, bool $force = false): void
    {
        $link = NodeZoneSync::query()->where('node_id', $node->id)->where('zone_id', $zoneId)->first();
        // Contract view of the published revision (the same JSON the gateway serves).
        $snapshot = DB::table('gw_v1_zone_snapshot')->where('zone_id', $zoneId)->first(['zone_name', 'serial', 'snapshot']);

        if ($link === null || $snapshot === null) {
            return; // unlinked or deleted meanwhile
        }

        if (! $force && $link->status === SyncStatus::Synced && $link->synced_serial >= (int) $snapshot->serial) {
            return;
        }

        $zone = ZoneDTO::fromSnapshot((string) $snapshot->zone_name, (int) $snapshot->serial, (array) json_decode((string) $snapshot->snapshot, true));
        $from = $link->synced_serial;
        $started = hrtime(true);
        try {
            $this->push($node, $zone, $link);
        } catch (DriverException $e) {
            self::transfer($node, $zoneId, $zone, $from, $started, 'failed', $e->getMessage());

            throw $e;
        }
        self::transfer($node, $zoneId, $zone, $from, $started, 'ok', null);
    }

    /**
     * @throws DriverException
     */
    private function push(Node $node, ZoneDTO $zone, NodeZoneSync $link): void
    {
        $driver = $this->nodeDriver->for($node, write: true);

        if (! $this->drivers->supportsZoneType($driver, $zone->type)) {
            throw new DriverException(__('Driver :driver does not support :type zones.', ['driver' => $node->driver_type, 'type' => $zone->type]), retryable: false);
        }

        $result = $zone->isForwarding() && $driver instanceof ForwardingDriverInterface
            ? $driver->pushForwardZone($zone)
            : ($driver instanceof AuthoritativeDriverInterface ? $driver->pushZone($zone) : null);

        if ($result === null || ! $result->ok) {
            throw new DriverException($result->message ?? __('Push refused by the driver.'), retryable: false);
        }

        // `warnings`: records the engine could not map (AdGuard/Pi-hole); `ds`: DNSSEC.
        $details = $result->details;
        if ($zone->dnssec && $driver instanceof AuthoritativeDriverInterface && $driver->capabilities()->dnssec) {
            $dnssec = $driver->enableDnssec($zone->name);
            $details = $dnssec->ok
                ? [...$details, ...$dnssec->details]
                // Synced, but without DS: say so on the link instead of hiding it.
                : [...$details, 'warnings' => [...($details['warnings'] ?? []), __('DNSSEC was not enabled: :error', ['error' => $dnssec->message])]];
        }

        // $link was read under the per-node write lock: never record a serial lower than one already recorded.
        $link->update([
            'status' => SyncStatus::Synced,
            'synced_serial' => max($link->synced_serial, $zone->serial),
            'synced_at' => now(),
            'lag_ms' => 0,
            'retry_count' => 0,
            'last_error' => null,
            'details' => $details === [] ? null : $details,
        ]);
    }

    /**
     * A `sync` row of the Replications list (docs/16 C31, §2.7 `zone_transfers`).
     */
    private static function transfer(Node $node, string $zoneId, ZoneDTO $zone, int $fromSerial, int $started, string $status, ?string $message): void
    {
        DB::table('zone_transfers')->insert([
            'id' => (string) Str::ulid(), 'zone_id' => $zoneId, 'zone_name' => $zone->name, 'kind' => 'sync', 'node_id' => $node->id,
            'peer' => $node->name, 'from_serial' => $fromSerial ?: null, 'to_serial' => $zone->serial,
            'duration_ms' => (int) ((hrtime(true) - $started) / 1_000_000), 'status' => $status,
            'message' => $message === null ? null : mb_substr($message, 0, 2000), 'created_at' => now(),
        ]);
    }
}
