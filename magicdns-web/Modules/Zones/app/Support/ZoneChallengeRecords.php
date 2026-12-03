<?php

declare(strict_types=1);

namespace Modules\Zones\Support;

use DomainException;
use Modules\Zones\Actions\DeleteRecordAction;
use Modules\Zones\Actions\UpsertRecordAction;
use Modules\Zones\Contracts\ChallengeRecords;
use Modules\Zones\Data\RecordData;
use Modules\Zones\Enums\RecordType;
use Modules\Zones\Enums\ZoneType;
use Modules\Zones\Models\Record;
use Modules\Zones\Models\View;
use Modules\Zones\Models\Zone;

final readonly class ZoneChallengeRecords implements ChallengeRecords
{
    private const TTL = 60;

    public function __construct(private UpsertRecordAction $upsert, private DeleteRecordAction $delete) {}

    public function put(string $domain, string $value): array
    {
        $zone = $this->zoneFor($domain);
        $this->upsert->handle($zone, new RecordData(type: RecordType::TXT, name: $this->owner($domain), content: $value, ttl: self::TTL, publish_now: true));

        return ['zone_id' => $zone->id, 'serial' => (int) $zone->refresh()->serial];
    }

    public function remove(string $domain, string $value): void
    {
        $record = Record::query()
            ->where('zone_id', $this->zoneFor($domain)->id)
            ->where('name', $this->owner($domain))
            ->where('type', RecordType::TXT)
            ->where('content', $value)
            ->first();

        if ($record !== null) {
            $this->delete->handle($record, publishNow: true);
        }
    }

    private function owner(string $domain): string
    {
        return '_acme-challenge.'.rtrim(strtolower($domain), '.').'.';
    }

    private function zoneFor(string $domain): Zone
    {
        $labels = explode('.', rtrim(strtolower($domain), '.'));
        $candidates = array_map(fn (int $i): string => implode('.', array_slice($labels, $i)).'.', array_keys($labels));

        $zone = Zone::query()
            ->whereRelation('view', 'name', View::DEFAULT)
            ->where('type', ZoneType::Native)
            ->whereIn('name', $candidates)
            ->orderByRaw('length(name) DESC')
            ->first();

        return $zone ?? throw new DomainException(__('No native zone contains :domain: create it or upload a custom certificate.', ['domain' => $domain]));
    }
}
