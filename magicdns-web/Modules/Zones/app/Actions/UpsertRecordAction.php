<?php

declare(strict_types=1);

namespace Modules\Zones\Actions;

use Illuminate\Support\Facades\DB;
use Illuminate\Validation\ValidationException;
use Modules\Zones\Data\RecordData;
use Modules\Zones\Models\Record;
use Modules\Zones\Models\Zone;
use Modules\Zones\Support\ReversePtr;
use Modules\Zones\Validators\PrePublishValidator;
use Modules\Zones\Validators\RfcRecordValidator;

/**
 * Validates (RFC), saves the record and publishes a new zone revision in one transaction (docs/02 §3.2).
 * A/AAAA may carry their PTR along (docs/14 §3); a missing reverse zone is a warning, never an error.
 * docs/16 C34: pre-publish checks run on every save; a zone with manual publication keeps the change pending unless
 * `publish_now` (refused on critical zones, which publish only through an approved request).
 */
final readonly class UpsertRecordAction
{
    public function __construct(
        private RfcRecordValidator $validator,
        private PublishZoneAction $publish,
        private ReversePtr $reversePtr,
        private PrePublishValidator $prePublish,
    ) {}

    /**
     * @param  list<string>  $warnings
     *
     * @param-out list<string> $warnings
     */
    public function handle(Zone $zone, RecordData $data, ?Record $record = null, ?string $actorId = null, array &$warnings = []): Record
    {
        return DB::transaction(function () use ($zone, $data, $record, $actorId, &$warnings): Record {
            // Lock the zone first so concurrent edits cannot both pass the CNAME-exclusivity check.
            $zone = Zone::query()->lockForUpdate()->findOrFail($zone->id);
            if ($zone->type->destinationsColumn() !== null) {
                throw ValidationException::withMessages(['type' => __('Forward and stub zones have no records.')]);
            }
            $attributes = $this->validator->validate($zone, $data, $record);
            array_push($warnings, ...$this->prePublish->check($zone, $attributes, $record));
            if ($actorId !== null) {
                self::guardPublishNow($zone, $data->publish_now);
            }
            $before = $record !== null && ! $record->disabled ? PublishZoneAction::row($record) : null;

            $record ??= new Record(['zone_id' => $zone->id]);
            $record->fill([...$attributes, 'disabled' => $data->disabled, 'comment' => $data->comment])->save();

            $this->publishChange($zone, $before, $data->disabled ? null : PublishZoneAction::row($record), $data->publish_now, $actorId);

            // The PTR lives in another zone: ReversePtr checks the actor may manage it, else it only warns.
            $linked = $record->ptrRecord()->exists();
            $warning = match (true) {
                $linked && ($data->ptr === false || ! $record->type->isAddress()) => $this->reversePtr->remove($record, $actorId),
                $data->disabled => $linked ? $this->reversePtr->disable($record, $actorId) : null,
                $record->type->isAddress() && ($data->ptr ?? $linked) => $this->reversePtr->sync($record, $zone, $actorId),
                default => null,
            };
            if ($warning !== null) {
                $warnings[] = $warning;
            }

            return $record;
        });
    }

    /**
     * @throws ValidationException
     */
    public static function guardPublishNow(Zone $zone, bool $publishNow): void
    {
        if ($publishNow && $zone->critical) {
            throw ValidationException::withMessages(['publish_now' => __('Changes to a critical zone are published after approval.')]);
        }
    }

    /**
     * Auto zones publish the whole table; manual zones publish nothing, or with "publish now" only this change on top
     * of the published records (other pending changes stay pending).
     *
     * @param  array<string, mixed>|null  $before  published shape of the record before the change (null = none)
     * @param  array<string, mixed>|null  $after  after the change (null = removed or disabled)
     */
    public function publishChange(Zone $zone, ?array $before, ?array $after, bool $publishNow, ?string $actorId): void
    {
        if (! $zone->publishesManually()) {
            $this->publish->handle($zone, $actorId);

            return;
        }
        if (! $publishNow) {
            return;
        }

        $records = PublishZoneAction::publishedRecords($zone);
        if ($before !== null) {
            foreach ($records as $i => $row) {
                if (self::same($row, $before)) {
                    unset($records[$i]);
                    break;
                }
            }
        }
        if ($after !== null) {
            $records[] = $after;
        }
        $this->publish->handle($zone, $actorId, records: array_values($records));
    }

    /**
     * @param  array<string, mixed>  $a
     * @param  array<string, mixed>  $b
     */
    private static function same(array $a, array $b): bool
    {
        return [$a['name'], $a['type'], strtolower((string) $a['content']), (int) $a['ttl'], $a['priority'] ?? null]
            === [$b['name'], $b['type'], strtolower((string) $b['content']), (int) $b['ttl'], $b['priority'] ?? null];
    }
}
