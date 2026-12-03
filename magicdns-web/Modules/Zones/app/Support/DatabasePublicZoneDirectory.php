<?php

declare(strict_types=1);

namespace Modules\Zones\Support;

use Illuminate\Database\Eloquent\Builder;
use Modules\Zones\Contracts\PublicZoneDirectory;
use Modules\Zones\Enums\RecordType;
use Modules\Zones\Enums\ZoneType;
use Modules\Zones\Models\Record;
use Modules\Zones\Models\View;
use Modules\Zones\Models\Zone;

final class DatabasePublicZoneDirectory implements PublicZoneDirectory
{
    /** Zone records the whois "records" field may show. */
    private const array WHOIS_TYPES = ['A', 'AAAA', 'MX', 'TXT'];

    public function find(string $fqdn, array $classes): ?array
    {
        $zone = $this->zones($classes)->where('zones.name', $fqdn)->first();
        if ($zone === null) {
            return null;
        }
        $records = $zone->records()->where('disabled', false)->orderBy('name')->orderBy('type')->limit(500)->get();

        return [
            'name' => $zone->name,
            'serial' => $zone->serial,
            'updated_at' => $zone->updated_at?->toIso8601ZuluString(),
            'dnssec' => $zone->dnssec_enabled,
            'ds' => $zone->dsRecords(),
            'nameservers' => $records->filter(fn (Record $r): bool => $r->type === RecordType::NS && $r->name === $zone->name)->pluck('content')->values()->all(),
            'contact' => (string) $zone->soa_admin_email,
            'records' => $records->filter(fn (Record $r): bool => in_array($r->type->value, self::WHOIS_TYPES, true))->take(100)->map(self::record(...))->values()->all(),
        ];
    }

    public function list(array $classes, int $page, int $perPage): array
    {
        $page = $this->zones($classes)->orderBy('zones.name')->paginate($perPage, ['zones.*'], 'page', $page);

        return [
            'data' => collect($page->items())->map(fn (Zone $z): array => ['name' => $z->name, 'serial' => $z->serial,
                'updated_at' => $z->updated_at?->toIso8601ZuluString(), 'dnssec' => $z->dnssec_enabled])->values()->all(),
            'total' => $page->total(),
        ];
    }

    public function lookup(string $fqdn, string $type, array $classes): ?array
    {
        $labels = explode('.', rtrim($fqdn, '.'));
        $suffixes = array_map(fn (int $i): string => implode('.', array_slice($labels, $i)).'.', array_keys($labels));
        $defaultView = View::query()->where('name', View::DEFAULT)->value('id');
        // Closest enclosing zone; the default view wins over the others for the same name.
        $zone = $this->zones($classes)->whereIn('zones.name', $suffixes)->get()
            ->sortBy([fn (Zone $a, Zone $b): int => strlen($b->name) <=> strlen($a->name), fn (Zone $a, Zone $b): int => ($b->view_id === $defaultView) <=> ($a->view_id === $defaultView)])
            ->first();
        if ($zone === null) {
            return null;
        }

        return ['zone' => $zone->name, 'records' => $zone->records()->where('disabled', false)->where('name', $fqdn)->where('type', $type)
            ->orderBy('content')->limit(100)->get()->map(self::record(...))->values()->all()];
    }

    /**
     * @param  list<string>  $classes
     * @return Builder<Zone>
     */
    private function zones(array $classes): Builder
    {
        return Zone::query()->whereIn('zones.type', [ZoneType::Native, ZoneType::Master, ZoneType::Slave])
            ->where(function (Builder $q) use ($classes): void {
                foreach ($classes as $class) {
                    $q->orWhere(fn (Builder $q) => $q->ofClass($class));
                }
            });
    }

    /**
     * @return array{name: string, type: string, ttl: int, content: string}
     */
    private static function record(Record $r): array
    {
        return ['name' => $r->name, 'type' => $r->type->value, 'ttl' => $r->ttl,
            'content' => $r->type->requiresPriority() ? $r->priority.' '.$r->content : $r->content];
    }
}
