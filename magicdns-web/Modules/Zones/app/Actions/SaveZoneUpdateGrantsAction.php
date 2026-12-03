<?php

declare(strict_types=1);

namespace Modules\Zones\Actions;

use Illuminate\Support\Facades\DB;
use Illuminate\Support\Str;
use Illuminate\Validation\ValidationException;
use Modules\Zones\Enums\RecordType;
use Modules\Zones\Enums\ZoneType;
use Modules\Zones\Models\TsigKey;
use Modules\Zones\Models\Zone;
use Modules\Zones\Models\ZoneUpdateGrant;
use Modules\Zones\Support\DomainName;

/**
 * Replaces the RFC 2136 grants of a native zone (docs/16 C3). A change publishes a revision so the gateway resends the
 * zone with its new `UpdateConfig`.
 */
final readonly class SaveZoneUpdateGrantsAction
{
    private const int MAX_GRANTS = 32;

    public function __construct(private PublishZoneAction $publish) {}

    /**
     * @param  list<array{tsig_key?: mixed, types?: mixed, name_suffix?: mixed}>  $grants
     */
    public function handle(Zone $zone, array $grants, ?string $actorId = null): Zone
    {
        if ($zone->type !== ZoneType::Native) {
            throw ValidationException::withMessages(['grants' => __('Only native zones accept dynamic updates.')]);
        }
        if (count($grants) > self::MAX_GRANTS) {
            throw ValidationException::withMessages(['grants' => __('At most :max entries.', ['max' => (string) self::MAX_GRANTS])]);
        }

        $errors = [];
        $rows = [];
        foreach ($grants as $i => $grant) {
            $key = trim((string) ($grant['tsig_key'] ?? ''));
            $keyId = $key === '' ? null : TsigKey::query()
                ->when(Str::isUlid($key), fn ($q) => $q->whereKey(strtolower($key)), fn ($q) => $q->where('name', rtrim(strtolower($key), '.').'.'))
                ->value('id');
            if ($keyId === null) {
                $errors["grants.{$i}.tsig_key"] = __('Unknown TSIG key.');
            }

            $types = array_values(array_unique(array_map(fn (mixed $t): string => strtoupper(trim((string) $t)), (array) ($grant['types'] ?? []))));
            foreach ($types as $type) {
                if (RecordType::tryFrom($type) === null) {
                    $errors["grants.{$i}.types"] = __('Unknown record type: :type', ['type' => $type]);
                }
            }
            sort($types);

            $suffixInput = trim((string) ($grant['name_suffix'] ?? ''));
            $suffix = $suffixInput === '' ? null : DomainName::owner($suffixInput, $zone->name);
            if ($suffixInput !== '' && $suffix === null) {
                $errors["grants.{$i}.name_suffix"] = __('Invalid name or outside the zone.');
            }
            // The apex covers the whole zone: same as no suffix.
            $suffix = $suffix === $zone->name ? null : $suffix;

            $rows[$keyId.'|'.$suffix] = ['tsig_key_id' => (string) $keyId, 'types' => $types === [] ? null : $types, 'name_suffix' => $suffix];
        }

        if ($errors !== []) {
            throw ValidationException::withMessages($errors);
        }

        $rows = array_values($rows);
        $current = $zone->updateGrants()->orderBy('id')->get()
            ->map(fn (ZoneUpdateGrant $g): array => ['tsig_key_id' => $g->tsig_key_id, 'types' => $g->types, 'name_suffix' => $g->name_suffix])->all();
        if (self::canonical($current) === self::canonical($rows)) {
            return $zone;
        }

        return DB::transaction(function () use ($zone, $rows, $current, $actorId): Zone {
            $zone->updateGrants()->delete();
            foreach ($rows as $row) {
                $zone->updateGrants()->create($row);
            }
            activity()->performedOn($zone)->withProperties(['old' => ['update_grants' => $current], 'attributes' => ['update_grants' => $rows]])->log('update grants changed');
            $this->publish->handle($zone, $actorId);

            return $zone->refresh();
        });
    }

    /**
     * @param  list<array{tsig_key_id: string, types: list<string>|null, name_suffix: string|null}>  $grants
     */
    private static function canonical(array $grants): string
    {
        $keys = array_map(fn (array $g): string => json_encode([$g['tsig_key_id'], $g['types'] ?? [], (string) $g['name_suffix']], JSON_THROW_ON_ERROR), $grants);
        sort($keys);

        return implode("\n", $keys);
    }
}
