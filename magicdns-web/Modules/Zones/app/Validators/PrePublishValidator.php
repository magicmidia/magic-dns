<?php

declare(strict_types=1);

namespace Modules\Zones\Validators;

use Illuminate\Validation\ValidationException;
use Modules\Zones\Enums\RecordType;
use Modules\Zones\Models\Record;
use Modules\Zones\Models\Zone;
use Modules\Zones\Settings\ZoneDefaultsSettings;

/**
 * Checks before publishing (docs/16 C34, ZoneDefaultsSettings): CNAME at the apex is an error; an in-zone target that
 * does not exist yet and a TTL below 60 s are warnings (records are often added before their target). Out-of-zone
 * targets are not resolved (no DNS lookups here).
 */
final readonly class PrePublishValidator
{
    private const int LOW_TTL = 60;

    /** Types whose content (or its last field) is a host name. */
    private const array TARGET_TYPES = ['CNAME', 'MX', 'NS', 'SRV', 'DNAME'];

    /**
     * @param  array{name: string, type: RecordType, content: string, ttl: int}  $record  validated attributes
     * @return list<string> warnings
     *
     * @throws ValidationException
     */
    public function check(Zone $zone, array $record, ?Record $ignore = null): array
    {
        $settings = app(ZoneDefaultsSettings::class);
        $type = $record['type']->value;

        if ($settings->validate_cname_apex && $type === 'CNAME' && $record['name'] === $zone->name) {
            throw ValidationException::withMessages(['type' => __('A CNAME cannot be at the zone apex.')]);
        }

        $warnings = [];
        if ($settings->validate_targets && in_array($type, self::TARGET_TYPES, true)) {
            $parts = preg_split('/\s+/', trim($record['content'])) ?: [];
            $target = strtolower(rtrim((string) end($parts), '.').'.');
            $inZone = $target === $zone->name || str_ends_with($target, '.'.$zone->name);
            if ($inZone && $target !== $record['name'] && ! $zone->records()->where('disabled', false)->where('name', $target)
                ->when($ignore !== null, fn ($q) => $q->whereKeyNot($ignore->id))->exists()) {
                $warnings[] = __('The target :target does not exist in the zone.', ['target' => $target]);
            }
        }

        if ($settings->warn_low_ttl && $record['ttl'] < self::LOW_TTL) {
            $warnings[] = __('TTL below :ttl seconds increases the load on the servers.', ['ttl' => (string) self::LOW_TTL]);
        }

        return $warnings;
    }
}
