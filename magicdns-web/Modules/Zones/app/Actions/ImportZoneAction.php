<?php

declare(strict_types=1);

namespace Modules\Zones\Actions;

use Illuminate\Support\Facades\DB;
use Illuminate\Validation\ValidationException;
use Modules\Core\Settings\GeneralSettings;
use Modules\Zones\Data\ZoneData;
use Modules\Zones\Models\Zone;
use Modules\Zones\Support\DomainName;
use Modules\Zones\Support\RecordReplacer;
use Modules\Zones\Support\RevisionDiff;
use Modules\Zones\Support\ZoneFile;

/**
 * Zone import (docs/14 §4): the file's records replace the zone's enabled records (or fill a new native zone) and
 * one revision is published. A dry run does exactly the same inside a transaction that is rolled back, so the
 * preview (diff + per-line warnings) is what applying would do. Only the file's SOA timers are used on an existing
 * zone; a new zone also takes its primary NS and e-mail.
 * Options (docs/16 M-ZONAS): `replace` = false keeps the zone's records and only adds the file's new ones;
 * `skip_soa_ns` = true ignores the file's SOA (timers, primary NS, e-mail) and its apex NS records.
 *
 * @phpstan-import-type Diff from RevisionDiff
 */
final readonly class ImportZoneAction
{
    private const SOA_TIMERS = ['refresh', 'retry', 'expire', 'minimum'];

    public function __construct(
        private CreateZoneAction $create,
        private RecordReplacer $replacer,
        private PublishZoneAction $publish,
    ) {}

    /**
     * @param  Zone|null  $zone  null = import as a new zone named $name (or the file's $ORIGIN/SOA owner/`name`)
     * @param  array{replace?: bool, skip_soa_ns?: bool}  $options
     * @return array{zone_id: string|null, name: string, serial: int|null, diff: Diff, warnings: list<string>}
     *
     * @throws ValidationException
     */
    public function handle(?Zone $zone, string $format, string $content, bool $dryRun, ?string $actorId = null, ?string $name = null, ?string $view = null, array $options = []): array
    {
        $origin = $zone !== null ? $zone->name : ((string) $name !== '' ? DomainName::absolute((string) $name) : null);
        $parsed = ZoneFile::parse($format, $content, $origin, app(GeneralSettings::class)->default_ttl);
        $skipSoaNs = (bool) ($options['skip_soa_ns'] ?? false);
        if ($skipSoaNs) {
            $parsed['soa'] = [];
        }
        // A BIND $ORIGIN/SOA owner qualifies the relative names: another zone's file would make every record "outside
        // the zone" and the import would empty this one. (JSON/YAML owners are relative to the target zone.)
        if ($zone !== null && $format === 'bind' && $parsed['name'] !== null && DomainName::owner($parsed['name'], $zone->name) === null) {
            throw ValidationException::withMessages(['content' => __('The file is for zone :file, not :zone.', ['file' => $parsed['name'], 'zone' => $zone->name])]);
        }
        $level = DB::transactionLevel();
        DB::beginTransaction();

        try {
            if ($zone === null) {
                $zoneName = (string) $name !== '' ? (string) $name : ($parsed['name'] ?? '');
                if ($zoneName === '') {
                    throw ValidationException::withMessages(['name' => __('Give the zone name (the file has no $ORIGIN or SOA).')]);
                }
                $zone = $this->create->handle(new ZoneData(
                    name: $zoneName,
                    // Without the file's SOA, the zone defaults apply (docs/16 C34).
                    soa_primary_ns: $skipSoaNs ? null : (string) ($parsed['soa']['primary_ns'] ?? 'localhost.'),
                    soa_admin_email: $skipSoaNs ? null : (string) ($parsed['soa']['admin_email'] ?? 'hostmaster@'.rtrim(strtolower($zoneName), '.')),
                    view: $view,
                ), $actorId);
                $created = true;
                $before = ['records' => []];
            } else {
                $zone = Zone::query()->lockForUpdate()->findOrFail($zone->id);
                if ($zone->type->destinationsColumn() !== null) {
                    throw ValidationException::withMessages(['format' => __('Forward and stub zones have no records.')]);
                }
                $created = false;
                $before = $zone->revisions()->latest('serial')->first()->snapshot ?? ['records' => []];
            }

            foreach (self::SOA_TIMERS as $timer) {
                $value = $parsed['soa'][$timer] ?? null;
                if (is_int($value) && $value >= ($timer === 'minimum' ? 0 : 1) && $value <= 2147483647) {
                    $zone->setAttribute("soa_{$timer}", $value);
                }
            }
            $zone->save();

            $records = self::filterRecords($zone, $parsed['records'], $skipSoaNs, ! $created && ! ($options['replace'] ?? true));
            $applied = 0;
            $warnings = [...$parsed['warnings'], ...$this->replacer->replace($zone, $records, $actorId, $applied)];
            // Not one valid record would wipe the zone (wrong file, wrong format): preview says so, applying refuses.
            if (! $created && $applied === 0 && $parsed['records'] !== []) {
                $refusal = __('None of the :count records is valid; the import will not be applied.', ['count' => (string) count($parsed['records'])]);
                if (! $dryRun) {
                    throw ValidationException::withMessages(['content' => $refusal]);
                }
                $warnings[] = ['line' => null, 'message' => $refusal];
            }
            $diff = RevisionDiff::compare($before, $this->publish->snapshot($zone));
            $messages = array_map(fn (array $w): string => $w['line'] === null
                ? $w['message']
                : __('Line :line: :message', ['line' => (string) $w['line'], 'message' => $w['message']]), $warnings);

            if ($dryRun) {
                DB::rollBack();

                return ['zone_id' => $created ? null : $zone->id, 'name' => $zone->name, 'serial' => null, 'diff' => $diff, 'warnings' => $messages];
            }

            $revision = $this->publish->handle($zone, $actorId);
            DB::commit();

            return ['zone_id' => $zone->id, 'name' => $zone->name, 'serial' => $revision->serial, 'diff' => $diff, 'warnings' => $messages];
        } catch (\Throwable $e) {
            while (DB::transactionLevel() > $level) {
                DB::rollBack();
            }

            throw $e;
        }
    }

    /**
     * The record set to import: without the apex SOA/NS when skipped; when merging, the zone's enabled records first and
     * then the file's records that are not already there (same owner, type and content).
     *
     * @param  list<array{name: string, type: string, content: string, ttl: int, priority: int|null, line?: int|null}>  $records
     * @return list<array{name: string, type: string, content: string, ttl: int, priority: int|null, line?: int|null}>
     */
    private static function filterRecords(Zone $zone, array $records, bool $skipSoaNs, bool $merge): array
    {
        if ($skipSoaNs) {
            $records = array_values(array_filter($records, fn (array $r): bool => ! in_array(strtoupper($r['type']), ['SOA', 'NS'], true)
                || (strtoupper($r['type']) === 'NS' && DomainName::owner($r['name'], $zone->name) !== $zone->name)));
        }
        if (! $merge) {
            return $records;
        }

        $key = fn (string $owner, string $type, string $content): string => $owner.' '.strtoupper($type).' '.rtrim(strtolower(trim($content)), '.');
        $current = [];
        $seen = [];
        foreach ($zone->records()->where('disabled', false)->get() as $r) {
            $current[] = ['name' => $r->name, 'type' => $r->type->value, 'content' => $r->content, 'ttl' => $r->ttl, 'priority' => $r->priority, 'line' => null];
            $seen[$key($r->name, $r->type->value, $r->content)] = true;
        }

        return [...$current, ...array_values(array_filter($records, fn (array $r): bool => ! isset($seen[$key((string) DomainName::owner($r['name'], $zone->name), $r['type'], $r['content'])])))];
    }
}
