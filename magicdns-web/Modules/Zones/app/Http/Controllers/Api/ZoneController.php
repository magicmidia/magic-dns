<?php

declare(strict_types=1);

namespace Modules\Zones\Http\Controllers\Api;

use Illuminate\Http\Request;
use Illuminate\Http\Resources\Json\AnonymousResourceCollection;
use Illuminate\Http\Response;
use Modules\Zones\Actions\CreateZoneAction;
use Modules\Zones\Actions\DeleteZoneAction;
use Modules\Zones\Actions\DisableDnssecAction;
use Modules\Zones\Actions\EnableDnssecAction;
use Modules\Zones\Actions\UpdateZoneTransferAction;
use Modules\Zones\Data\ZoneData;
use Modules\Zones\Http\Controllers\ZoneSecurityController;
use Modules\Zones\Http\Resources\ZoneResource;
use Modules\Zones\Http\Resources\ZoneRevisionResource;
use Modules\Zones\Models\Zone;
use Spatie\QueryBuilder\QueryBuilder;

/**
 * Public API v1 zones (docs/08). Same actions as the Web UI.
 */
final class ZoneController
{
    public function index(Request $request): AnonymousResourceCollection
    {
        $perPage = (int) ($request->validate(['per_page' => ['integer', 'between:1,200']])['per_page'] ?? 50);

        $zones = QueryBuilder::for(Zone::query()->visibleTo($request->user()))
            ->allowedFilters('name')
            ->withCount('records')
            ->orderBy('name')
            ->paginate($perPage)
            ->withQueryString();

        return ZoneResource::collection($zones);
    }

    public function store(ZoneData $data, CreateZoneAction $create, Request $request): ZoneResource
    {
        // A freshly created model makes the resource answer 201.
        return ZoneResource::make($create->handle($data, $request->user()?->getKey())->loadCount('records'));
    }

    public function show(Zone $zone): ZoneResource
    {
        return ZoneResource::make($zone->loadCount('records'));
    }

    public function destroy(Zone $zone, DeleteZoneAction $delete): Response
    {
        $delete->handle($zone);

        return response()->noContent();
    }

    /**
     * `POST /zones/{zone}/dnssec` `{enabled, algorithm?, denial?}` (docs/12 §2.1).
     */
    public function dnssec(Zone $zone, Request $request, EnableDnssecAction $enable, DisableDnssecAction $disable): ZoneResource
    {
        return ZoneResource::make(ZoneSecurityController::toggleDnssec($zone, $request, $enable, $disable)->loadCount('records'));
    }

    /**
     * `PUT /zones/{zone}/transfer` `{transfer_allow?, also_notify?, tsig_key_id?}` (docs/12 §4).
     */
    public function transfer(Zone $zone, Request $request, UpdateZoneTransferAction $update): ZoneResource
    {
        return ZoneResource::make($update->handle($zone, ZoneSecurityController::transferInput($request), $request->user()?->getKey())->loadCount('records'));
    }

    public function revisions(Zone $zone): AnonymousResourceCollection
    {
        return ZoneRevisionResource::collection($zone->revisions()->latest('serial')->limit(10)->get());
    }
}
