<?php

declare(strict_types=1);

namespace Modules\Zones\Actions;

use Illuminate\Database\Eloquent\Builder;
use Illuminate\Support\Collection;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\RateLimiter;
use Illuminate\Validation\ValidationException;
use Modules\Core\Settings\SecuritySettings;
use Modules\Zones\Data\RecordData;
use Modules\Zones\Enums\RecordType;
use Modules\Zones\Enums\ZoneType;
use Modules\Zones\Models\Record;
use Modules\Zones\Models\Zone;
use Modules\Zones\Models\ZoneUpdateGrant;
use Modules\Zones\Support\DomainName;
use Modules\Zones\Support\DynamicUpdateRefusal;
use Modules\Zones\Validators\RfcRecordValidator;

/**
 * RFC 2136 UPDATE forwarded by a node (docs/16 C3, A3/B4): the node already verified the TSIG; here the grant is
 * checked again, prerequisites are evaluated (§3.2) and the update section is applied (§3.4) atomically, under the zone
 * lock, producing at most **one** revision. Answers `{rcode, serial, message}` (`serial` = 0 when nothing changed).
 *
 * @phpstan-type Prerequisite array{kind: string, name: string, type?: string|null, contents?: list<string>|null}
 * @phpstan-type Op array{kind: string, record: array{name: string, type?: string|null, content?: string|null, ttl?: int|null, priority?: int|null}}
 * @phpstan-type Result array{rcode: string, serial: int, message: string}
 */
final readonly class ApplyDynamicUpdateAction
{
    /** docs/16 C3: per TSIG key. */
    public const int MAX_PER_MINUTE = 60;

    /** RFC 2136 §3.4.2: maintained by the signer, never by UPDATE. */
    private const array DNSSEC_TYPES = ['DNSKEY', 'RRSIG', 'NSEC', 'NSEC3', 'NSEC3PARAM', 'CDS', 'CDNSKEY'];

    public function __construct(private RfcRecordValidator $validator, private PublishZoneAction $publish) {}

    /**
     * @param  list<Prerequisite>  $prerequisites
     * @param  list<Op>  $ops
     * @return Result
     */
    public function handle(Zone $zone, string $keyName, string $nodeId, string $clientIp, array $prerequisites, array $ops): array
    {
        $keyName = rtrim(strtolower(trim($keyName)), '.').'.';

        if (! app(SecuritySettings::class)->dynamic_update_enabled) {
            return self::result('REFUSED', 'Dynamic updates are disabled.');
        }
        if ($zone->type !== ZoneType::Native) {
            return self::result('NOTAUTH', 'Only native zones accept dynamic updates.');
        }
        if ($zone->publishesManually()) {
            // docs/16 C34: an UPDATE must take effect at once; manual/critical zones publish only by hand.
            return self::result('REFUSED', 'The zone is published manually.');
        }

        $grants = $zone->updateGrants()->whereHas('tsigKey', fn ($q) => $q->where('name', $keyName))->get();
        if ($grants->isEmpty()) {
            return self::result('REFUSED', 'Key not granted for this zone.');
        }
        if (! RateLimiter::attempt('dynamic-update:'.$keyName, self::MAX_PER_MINUTE, fn (): bool => true)) {
            return self::result('REFUSED', 'Too many updates for this key.');
        }

        try {
            return DB::transaction(function () use ($zone, $keyName, $nodeId, $clientIp, $prerequisites, $ops, $grants): array {
                $zone = Zone::query()->lockForUpdate()->findOrFail($zone->id);

                foreach ($prerequisites as $prerequisite) {
                    $failure = $this->prerequisite($zone, $prerequisite);
                    if ($failure !== null) {
                        return $failure;
                    }
                }

                $changed = false;
                foreach ($ops as $op) {
                    $changed = $this->apply($zone, $op, $grants) || $changed;
                }
                if (! $changed) {
                    return self::result('NOERROR', 'No change.');
                }

                $revision = $this->publish->handle($zone);
                activity()->performedOn($zone)->withProperties([
                    'causer' => 'tsig:'.$keyName, 'node_id' => $nodeId, 'client_ip' => $clientIp, 'serial' => $revision->serial, 'ops' => count($ops),
                ])->log('dynamic update');

                return ['rcode' => 'NOERROR', 'serial' => $revision->serial, 'message' => ''];
            });
        } catch (DynamicUpdateRefusal $refusal) {
            // All or nothing (RFC 2136 §3.4): the transaction rolled back every operation applied so far.
            return self::result($refusal->rcode, $refusal->getMessage());
        }
    }

    /**
     * @param  Prerequisite  $prerequisite
     * @return Result|null null = satisfied
     */
    private function prerequisite(Zone $zone, array $prerequisite): ?array
    {
        $name = $this->name($zone, $prerequisite['name']);
        if ($name === null) {
            return self::result('NOTZONE', 'Name outside the zone: '.$prerequisite['name']);
        }
        $type = strtoupper((string) ($prerequisite['type'] ?? ''));
        $records = $this->records($zone, $name);
        $rrset = $records->where('type', RecordType::tryFrom($type));

        return match ($prerequisite['kind']) {
            'name_in_use' => $records->isEmpty() ? self::result('NXDOMAIN', 'Name not in use: '.$name) : null,
            'name_not_in_use' => $records->isNotEmpty() ? self::result('YXDOMAIN', 'Name in use: '.$name) : null,
            'rrset_exists' => $rrset->isEmpty() ? self::result('NXRRSET', "RRset absent: {$name} {$type}") : null,
            'rrset_absent' => $rrset->isNotEmpty() ? self::result('YXRRSET', "RRset exists: {$name} {$type}") : null,
            'rrset_exists_value' => $this->sameRrset($rrset, $type, $prerequisite['contents'] ?? []) ? null : self::result('NXRRSET', "RRset differs: {$name} {$type}"),
            default => self::result('REFUSED', 'Unknown prerequisite: '.$prerequisite['kind']),
        };
    }

    /**
     * @param  Op  $op
     * @param  Collection<int, ZoneUpdateGrant>  $grants
     * @return bool whether the zone changed
     *
     * @throws DynamicUpdateRefusal
     */
    private function apply(Zone $zone, array $op, Collection $grants): bool
    {
        $record = $op['record'];
        $name = $this->name($zone, $record['name']) ?? throw new DynamicUpdateRefusal('NOTZONE', 'Name outside the zone: '.$record['name']);
        $typeName = strtoupper((string) ($record['type'] ?? 'ANY'));
        $apex = $name === $zone->name;

        $affected = $op['kind'] === 'delete_name'
            ? $this->records($zone, $name)->reject(fn (Record $r): bool => $apex && $r->type === RecordType::NS)->map(fn (Record $r): string => $r->type->value)->unique()->values()->all()
            : [$typeName];
        foreach ($affected as $t) {
            if (! $grants->contains(fn (ZoneUpdateGrant $g): bool => $g->coversName($name) && in_array($t, $g->allowedTypes(), true))) {
                throw new DynamicUpdateRefusal('REFUSED', "Key not allowed to update {$name} {$t}.");
            }
        }

        // SOA is the zone's own data and DNSSEC types belong to the signer: ignored as the RFC prescribes.
        if ($typeName === 'SOA' || in_array($typeName, self::DNSSEC_TYPES, true)) {
            return false;
        }
        if ($op['kind'] === 'delete_name') {
            return $this->delete($this->query($zone, $name)->when($apex, fn ($q) => $q->where('type', '!=', RecordType::NS))) > 0;
        }

        $type = RecordType::tryFrom($typeName) ?? throw new DynamicUpdateRefusal('REFUSED', 'Unsupported record type: '.$typeName);

        return match ($op['kind']) {
            'add' => $this->add($zone, $name, $type, $record),
            'delete_rrset' => ! ($apex && $type === RecordType::NS) && $this->delete($this->query($zone, $name)->where('type', $type)) > 0,
            'delete_rr' => $this->deleteRr($zone, $name, $type, $record),
            default => throw new DynamicUpdateRefusal('REFUSED', 'Unknown operation: '.$op['kind']),
        };
    }

    /**
     * §3.4.2.2: CNAME conflicts are ignored, a duplicate RR only refreshes the TTL; the RRset keeps one TTL (the new one).
     *
     * @param  array{name: string, type?: string|null, content?: string|null, ttl?: int|null, priority?: int|null}  $record
     *
     * @throws DynamicUpdateRefusal
     */
    private function add(Zone $zone, string $name, RecordType $type, array $record): bool
    {
        [$content, $priority] = $this->rdata($type, (string) ($record['content'] ?? ''), $record['priority'] ?? null)
            ?? throw new DynamicUpdateRefusal('REFUSED', "Invalid {$type->value} data: ".($record['content'] ?? ''));
        $ttl = (int) ($record['ttl'] ?? 0);
        $others = $this->records($zone, $name);

        if ($type === RecordType::CNAME && ($name === $zone->name || $others->contains(fn (Record $r): bool => $r->type !== RecordType::CNAME))) {
            return false;
        }
        if ($type !== RecordType::CNAME && $others->contains('type', RecordType::CNAME)) {
            return false;
        }

        $rrset = $others->where('type', $type);
        if ($type === RecordType::CNAME) {
            // A name holds one CNAME: the new one replaces it.
            if ($rrset->contains(fn (Record $r): bool => $r->content === $content && $r->ttl === $ttl)) {
                return false;
            }
            $this->delete($this->query($zone, $name)->where('type', $type));
            $rrset = collect();
        }

        $changed = $this->query($zone, $name)->where('type', $type)->where('ttl', '!=', $ttl)->update(['ttl' => $ttl]) > 0;
        if ($rrset->contains(fn (Record $r): bool => $r->content === $content && $r->priority === $priority)) {
            return $changed;
        }

        try {
            $valid = $this->validator->validate($zone, new RecordData(type: $type, name: $name, content: $content, ttl: $ttl, priority: $priority));
        } catch (ValidationException $e) {
            throw new DynamicUpdateRefusal('REFUSED', (string) collect($e->errors())->flatten()->first());
        }
        $zone->records()->create($valid);

        return true;
    }

    /**
     * @param  array{name: string, type?: string|null, content?: string|null, ttl?: int|null, priority?: int|null}  $record
     *
     * @throws DynamicUpdateRefusal
     */
    private function deleteRr(Zone $zone, string $name, RecordType $type, array $record): bool
    {
        [$content, $priority] = $this->rdata($type, (string) ($record['content'] ?? ''), $record['priority'] ?? null)
            ?? throw new DynamicUpdateRefusal('REFUSED', "Invalid {$type->value} data: ".($record['content'] ?? ''));
        $query = $this->query($zone, $name)->where('type', $type)->where('content', $content)->when($type->requiresPriority(), fn ($q) => $q->where('priority', $priority));

        // The last apex NS is never removed (§3.4.2.4).
        if ($name === $zone->name && $type === RecordType::NS && $this->query($zone, $name)->where('type', $type)->count() <= 1) {
            return false;
        }

        return $this->delete($query) > 0;
    }

    /**
     * Wire presentation → stored [content, priority]: MX/SRV carry the priority as first field unless given apart.
     *
     * @return array{0: string, 1: int|null}|null
     */
    private function rdata(RecordType $type, string $content, ?int $priority): ?array
    {
        $content = trim($content);
        if ($type->requiresPriority() && $priority === null) {
            if (preg_match('/^(\d{1,5})\s+(.+)$/s', $content, $m) !== 1) {
                return null;
            }
            [$priority, $content] = [(int) $m[1], $m[2]];
        }
        $canonical = $this->validator->canonicalContent($type, $content);

        return $canonical === null ? null : [$canonical, $type->requiresPriority() ? $priority : null];
    }

    /**
     * @param  Collection<int, Record>  $rrset
     * @param  list<string>  $contents
     */
    private function sameRrset(Collection $rrset, string $typeName, array $contents): bool
    {
        $type = RecordType::tryFrom($typeName);
        if ($type === null) {
            return false;
        }

        $expected = [];
        foreach ($contents as $content) {
            $rdata = $this->rdata($type, $content, null);
            if ($rdata === null) {
                return false;
            }
            $expected[] = $rdata[1].' '.$rdata[0];
        }
        $actual = $rrset->map(fn (Record $r): string => ($type->requiresPriority() ? $r->priority : null).' '.$r->content)->unique()->sort()->values()->all();
        $expected = array_values(array_unique($expected));
        sort($expected);

        return $expected === $actual;
    }

    private function name(Zone $zone, string $name): ?string
    {
        $fqdn = DomainName::absolute($name, allowWildcard: true);

        return $fqdn !== null && ($fqdn === $zone->name || str_ends_with($fqdn, '.'.$zone->name)) ? $fqdn : null;
    }

    /**
     * Enabled records only: disabled ones are not served, so they do not exist for the RFC.
     *
     * @return Collection<int, Record>
     */
    private function records(Zone $zone, string $name): Collection
    {
        return $this->query($zone, $name)->get();
    }

    /**
     * @return Builder<Record>
     */
    private function query(Zone $zone, string $name): Builder
    {
        return Record::query()->where('zone_id', $zone->id)->where('name', $name)->where('disabled', false);
    }

    /**
     * Row by row so model events (PTR links, activity log) run.
     *
     * @param  Builder<Record>  $query
     */
    private function delete(Builder $query): int
    {
        $records = $query->get();
        $records->each->delete();

        return $records->count();
    }

    /**
     * @return Result
     */
    private static function result(string $rcode, string $message): array
    {
        return ['rcode' => $rcode, 'serial' => 0, 'message' => $message];
    }
}
