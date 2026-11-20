<?php

declare(strict_types=1);

namespace Modules\Zones\Support;

use Illuminate\Support\Facades\DB;
use Illuminate\Support\Str;
use Illuminate\Validation\ValidationException;
use Modules\Zones\Actions\CreateZoneAction;
use Modules\Zones\Actions\PublishZoneAction;
use Modules\Zones\Contracts\ZoneImport;
use Modules\Zones\Data\RecordData;
use Modules\Zones\Data\ZoneData;
use Modules\Zones\Enums\RecordType;
use Modules\Zones\Models\Record;
use Modules\Zones\Models\View;
use Modules\Zones\Models\Zone;
use Modules\Zones\Validators\RfcRecordValidator;

final readonly class ZoneImporter implements ZoneImport
{
    public function __construct(
        private CreateZoneAction $create,
        private RfcRecordValidator $validator,
        private PublishZoneAction $publish,
    ) {}

    public function exists(string $name): bool
    {
        $fqdn = DomainName::absolute($name);

        return $fqdn !== null && Zone::query()->where('view_id', View::default()->id)->where('name', $fqdn)->exists();
    }

    public function importNative(string $name, array $soa, array $records, ?string $actorId = null): array
    {
        return DB::transaction(function () use ($name, $soa, $records, $actorId): array {
            $zone = $this->create->handle(new ZoneData(
                name: $name,
                soa_primary_ns: $soa['primary_ns'] ?? 'localhost.',
                soa_admin_email: $soa['admin_email'] ?? 'hostmaster@'.rtrim(strtolower($name), '.'),
            ), $actorId);

            // The imported apex NS set replaces the one CreateZoneAction derives from the SOA.
            if (array_any($records, fn (array $r): bool => $r['type'] === 'NS' && rtrim(strtolower($r['name']), '.').'.' === $zone->name)) {
                $zone->records()->where('name', $zone->name)->where('type', RecordType::NS)->delete();
            }

            $timers = array_filter(
                array_intersect_key($soa, array_flip(['refresh', 'retry', 'expire', 'minimum'])),
                fn (int $v): bool => $v > 0 && $v <= 2147483647,
            );
            $zone->forceFill(array_combine(array_map(fn (string $k): string => "soa_{$k}", array_keys($timers)), $timers))->save();

            $warnings = [];
            $imported = 0;
            foreach ($records as $record) {
                $label = "{$record['name']} {$record['type']} ".Str::limit($record['content'], 60);
                $type = RecordType::tryFrom($record['type']);

                if ($type === null) {
                    $warnings[] = __(':record: type not supported, skipped.', ['record' => $label]);

                    continue;
                }

                try {
                    $attributes = $this->validator->validate($zone, new RecordData(
                        type: $type, name: $record['name'], content: $record['content'], ttl: $record['ttl'], priority: $record['priority'],
                    ));
                } catch (ValidationException $e) {
                    $warnings[] = __(':record: :error', ['record' => $label, 'error' => (string) collect($e->errors())->flatten()->first()]);

                    continue;
                }

                Record::query()->create(['zone_id' => $zone->id, ...$attributes]);
                $imported++;
            }

            $revision = $this->publish->handle($zone, $actorId);

            return ['zone_id' => $zone->id, 'serial' => (int) $revision->serial, 'imported' => $imported, 'warnings' => $warnings];
        });
    }
}
