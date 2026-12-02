<?php

declare(strict_types=1);

namespace Modules\Zones\Actions;

use App\Models\User;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\DB;
use Illuminate\Validation\ValidationException;
use Modules\Zones\Enums\ZoneType;
use Modules\Zones\Models\Zone;
use Modules\Zones\Support\DomainName;
use Modules\Zones\Validators\DestinationValidator;

/**
 * `PUT /zones/{zone}` (docs/16 C16): partial update of SOA, forwarders (forward) / masters (stub, slave), cluster_ids
 * and in_catalog, in **one** revision. Absent keys are kept. `publish_mode` (C34) is not part of this wave's scope.
 */
final readonly class UpdateZoneAction
{
    private const array SOA_TIMERS = ['soa_refresh', 'soa_retry', 'soa_expire', 'soa_minimum'];

    public function __construct(
        private DestinationValidator $destinations,
        private UpdateZoneClustersAction $clusters,
        private PublishZoneAction $publish,
    ) {}

    /**
     * @return array<string, mixed>
     */
    public static function input(Request $request): array
    {
        return $request->validate([
            'soa_primary_ns' => ['sometimes', 'string', 'max:253'],
            'soa_admin_email' => ['sometimes', 'email', 'max:255'],
            'soa_refresh' => ['sometimes', 'integer', 'between:1,2147483647'],
            'soa_retry' => ['sometimes', 'integer', 'between:1,2147483647'],
            'soa_expire' => ['sometimes', 'integer', 'between:1,2147483647'],
            'soa_minimum' => ['sometimes', 'integer', 'between:0,2147483647'],
            'forwarders' => ['sometimes', 'array'],
            'masters' => ['sometimes', 'array'],
            'cluster_ids' => ['sometimes', 'array'],
            'cluster_ids.*' => ['string', 'max:26'],
            'in_catalog' => ['sometimes', 'boolean'],
        ]);
    }

    /**
     * @param  array<string, mixed>  $input  from input()
     */
    public function handle(Zone $zone, array $input, ?User $actor = null): Zone
    {
        if ($zone->type === ZoneType::Catalog) {
            throw ValidationException::withMessages(['type' => __('The catalog zone is managed automatically.')]);
        }

        $attributes = [];
        $soa = array_intersect_key($input, array_flip(['soa_primary_ns', 'soa_admin_email', ...self::SOA_TIMERS]));
        $column = $zone->type->destinationsColumn();

        if ($soa !== [] && $column !== null) {
            throw ValidationException::withMessages(['soa_primary_ns' => __('Forward and stub zones have no editable SOA.')]);
        }
        if (isset($soa['soa_primary_ns'])) {
            $soa['soa_primary_ns'] = DomainName::absolute((string) $soa['soa_primary_ns'])
                ?? throw ValidationException::withMessages(['soa_primary_ns' => __('Invalid primary name server.')]);
        }
        $attributes += $soa;

        foreach (['forwarders', 'masters'] as $key) {
            if (! array_key_exists($key, $input)) {
                continue;
            }
            if ($key !== $column) {
                throw ValidationException::withMessages([$key => __('This zone type has no destinations.')]);
            }
            $attributes[$key] = $this->destinations->validate($zone->type, $input[$key], $key);
        }

        if (array_key_exists('in_catalog', $input)) {
            $attributes['in_catalog'] = (bool) $input['in_catalog'];
        }

        $clusterIds = array_key_exists('cluster_ids', $input) ? UpdateZoneClustersAction::validated($input['cluster_ids'], $actor) : null;

        return DB::transaction(function () use ($zone, $attributes, $clusterIds, $actor): Zone {
            $zone = Zone::query()->lockForUpdate()->findOrFail($zone->id);
            $zone->fill($attributes);
            $changed = $zone->isDirty();
            $zone->save();
            $removed = $clusterIds === null ? null : $this->clusters->apply($zone, $clusterIds);

            if ($changed || $removed !== null) {
                $this->publish->handle($zone, $actor?->getKey(), $removed ?? []);
            }

            return $zone->refresh();
        });
    }
}
