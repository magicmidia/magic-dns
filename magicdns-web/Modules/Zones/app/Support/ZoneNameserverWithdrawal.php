<?php

declare(strict_types=1);

namespace Modules\Zones\Support;

use Modules\Zones\Actions\DeleteRecordAction;
use Modules\Zones\Actions\UpsertRecordAction;
use Modules\Zones\Contracts\NameserverWithdrawal;
use Modules\Zones\Data\RecordData;
use Modules\Zones\Enums\RecordType;
use Modules\Zones\Enums\ZoneType;
use Modules\Zones\Models\Record;
use Modules\Zones\Models\Zone;

final readonly class ZoneNameserverWithdrawal implements NameserverWithdrawal
{
    public function __construct(private UpsertRecordAction $upsert, private DeleteRecordAction $delete) {}

    public function withdraw(string $host): array
    {
        $target = rtrim(strtolower($host), '.').'.';
        $removed = [];
        $records = Record::query()->where('type', RecordType::NS)->where('disabled', false)
            ->whereIn('content', [$target, rtrim($target, '.')])
            ->whereHas('zone', fn ($q) => $q->where('type', ZoneType::Native))->get();

        foreach ($records as $record) {
            $siblings = Record::query()->where('zone_id', $record->zone_id)->where('name', $record->name)
                ->where('type', RecordType::NS)->where('disabled', false)->count();
            if ($siblings <= 1) {
                continue; // never leave an owner without NS
            }
            $warnings = [];
            // 4th argument: publish now on zones that publish manually (ignored where the action has no such parameter).
            $this->delete->handle($record, null, $warnings, true);
            $removed[] = ['zone_id' => (string) $record->zone_id, 'name' => $record->name, 'content' => $record->content, 'ttl' => $record->ttl];
        }

        return $removed;
    }

    public function restore(array $records): void
    {
        foreach ($records as $row) {
            $zone = Zone::query()->find($row['zone_id']);
            $exists = $zone !== null && Record::query()->where('zone_id', $zone->id)->where('name', $row['name'])
                ->where('type', RecordType::NS)->where('content', $row['content'])->exists();
            if ($zone === null || $exists) {
                continue;
            }
            // The RRset TTL may have changed meanwhile: join it (RFC 2181 §5.2).
            $ttl = Record::query()->where('zone_id', $zone->id)->where('name', $row['name'])->where('type', RecordType::NS)->value('ttl') ?? $row['ttl'];
            $this->upsert->handle($zone, RecordData::from([
                'type' => RecordType::NS->value, 'name' => $row['name'], 'content' => $row['content'], 'ttl' => $ttl, 'publish_now' => true,
            ]));
        }
    }
}
