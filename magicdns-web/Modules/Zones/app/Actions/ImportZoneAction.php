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
     * @return array{zone_id: string|null, name: string, serial: int|null, diff: Diff, warnings: list<string>}
     *
     * @throws ValidationException
     */
    public function handle(?Zone $zone, string $format, string $content, bool $dryRun, ?string $actorId = null, ?string $name = null, ?string $view = null): array
    {
        $origin = $zone !== null ? $zone->name : ((string) $name !== '' ? DomainName::absolute((string) $name) : null);
        $parsed = ZoneFile::parse($format, $content, $origin, app(GeneralSettings::class)->default_ttl);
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
                    soa_primary_ns: (string) ($parsed['soa']['primary_ns'] ?? 'localhost.'),
                    soa_admin_email: (string) ($parsed['soa']['admin_email'] ?? 'hostmaster@'.rtrim(strtolower($zoneName), '.')),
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

            $applied = 0;
            $warnings = [...$parsed['warnings'], ...$this->replacer->replace($zone, $parsed['records'], $actorId, $applied)];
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
}
