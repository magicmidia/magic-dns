<?php

declare(strict_types=1);

namespace Modules\Nodes\Actions;

use Illuminate\Validation\ValidationException;
use Modules\Drivers\Contracts\AuthoritativeDriverInterface;
use Modules\Drivers\Data\ImportedZoneDTO;
use Modules\Drivers\Support\DriverConnection;
use Modules\Drivers\Support\DriverException;
use Modules\Nodes\Enums\SyncStatus;
use Modules\Nodes\Jobs\PushZoneToDriverJob;
use Modules\Nodes\Models\Node;
use Modules\Nodes\Models\NodeZoneSync;
use Modules\Nodes\Support\NodeDriver;
use Modules\Zones\Contracts\ZoneImport;

/**
 * pullZones() → native zones through the Zones module (docs/13 §2). Reading never writes to the server, so any
 * mode may import; linking the imported zones (MagicDNS takes over) needs a managed node. A zone whose import produced
 * warnings (engine or native import) is created but never linked: its push would delete the records left out.
 *
 * @phpstan-type Preview array{name: string, type: string, serial: int, records: int, warnings: list<string>, exists: bool}
 * @phpstan-type Outcome array{created: list<array{name: string, imported: int, warnings: list<string>, linked: bool, not_linked_reason: string|null}>, skipped: list<array{name: string, reason: string}>}
 */
final readonly class ImportNodeZonesAction
{
    public function __construct(private NodeDriver $nodeDriver, private ZoneImport $zones) {}

    /**
     * @return list<Preview>
     *
     * @throws DriverException
     * @throws ValidationException driver without import
     */
    public function preview(Node $node): array
    {
        return array_map(fn (ImportedZoneDTO $z): array => [
            'name' => $z->name,
            'type' => $z->type,
            'serial' => $z->serial,
            'records' => count($z->records),
            'warnings' => $z->warnings,
            'exists' => $this->zones->exists($z->name),
        ], $this->pull($node));
    }

    /**
     * @param  list<string>|null  $names  zones to import; null = all
     * @return Outcome
     *
     * @throws DriverException
     * @throws ValidationException
     */
    public function handle(Node $node, ?array $names, bool $link, ?string $actorId = null): array
    {
        if ($link && $node->sync_mode !== DriverConnection::MANAGED) {
            throw ValidationException::withMessages(['link' => __('Only managed nodes can have linked zones.')]);
        }

        $wanted = $names === null ? null : array_map(fn (string $n): string => rtrim(strtolower($n), '.').'.', $names);
        $outcome = ['created' => [], 'skipped' => []];

        foreach ($this->pull($node) as $zone) {
            if ($wanted !== null && ! in_array($zone->name, $wanted, true)) {
                continue;
            }

            try {
                $result = $this->zones->importNative($zone->name, $zone->soa, $zone->records, $actorId);
            } catch (ValidationException $e) {
                $outcome['skipped'][] = ['name' => $zone->name, 'reason' => (string) collect($e->errors())->flatten()->first()];

                continue;
            }

            $warnings = [...$zone->warnings, ...$result['warnings']];
            // The push replaces the server's zone with MagicDNS's copy: whatever the import dropped would be deleted.
            $linked = $link && $warnings === [];
            $outcome['created'][] = [
                'name' => $zone->name,
                'imported' => $result['imported'],
                'warnings' => $warnings,
                'linked' => $linked,
                'not_linked_reason' => $link && ! $linked
                    ? __('Not linked: :count record(s) on the server were not imported and would be deleted by the push. Fix the zone in MagicDNS, then link it.', ['count' => (string) count($warnings)])
                    : null,
            ];

            if ($linked) {
                NodeZoneSync::query()->create(['node_id' => $node->id, 'zone_id' => $result['zone_id'], 'status' => SyncStatus::Pending, 'synced_serial' => 0]);
                PushZoneToDriverJob::dispatch($node->id, $result['zone_id']);
            }
        }

        activity()->performedOn($node)->withProperties([
            'created' => array_column($outcome['created'], 'name'),
            'linked' => array_column(array_filter($outcome['created'], fn (array $z): bool => $z['linked']), 'name'),
            'skipped' => array_column($outcome['skipped'], 'name'),
        ])->log('zones imported from driver');

        return $outcome;
    }

    /**
     * @return list<ImportedZoneDTO>
     */
    private function pull(Node $node): array
    {
        $driver = $this->nodeDriver->for($node);

        if (! $driver instanceof AuthoritativeDriverInterface || ! $driver->capabilities()->import_zones) {
            throw ValidationException::withMessages(['zones' => __('This driver cannot import zones.')]);
        }

        return $driver->pullZones();
    }
}
