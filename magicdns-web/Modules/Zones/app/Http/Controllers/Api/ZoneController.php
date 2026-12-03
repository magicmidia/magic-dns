<?php

declare(strict_types=1);

namespace Modules\Zones\Http\Controllers\Api;

use Dedoc\Scramble\Attributes\BodyParameter;
use Dedoc\Scramble\Attributes\QueryParameter;
use Illuminate\Database\Eloquent\Builder;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use Illuminate\Http\Resources\Json\AnonymousResourceCollection;
use Illuminate\Http\Response;
use Modules\Zones\Actions\CreateZoneAction;
use Modules\Zones\Actions\DeleteZoneAction;
use Modules\Zones\Actions\DisableDnssecAction;
use Modules\Zones\Actions\EnableDnssecAction;
use Modules\Zones\Actions\ImportZoneAction;
use Modules\Zones\Actions\RollbackZoneAction;
use Modules\Zones\Actions\UpdateZoneAction;
use Modules\Zones\Actions\UpdateZoneTransferAction;
use Modules\Zones\Data\ZoneData;
use Modules\Zones\Http\Controllers\ZoneHistoryController;
use Modules\Zones\Http\Controllers\ZoneSecurityController;
use Modules\Zones\Http\Resources\ZoneResource;
use Modules\Zones\Http\Resources\ZoneRevisionResource;
use Modules\Zones\Models\View;
use Modules\Zones\Models\Zone;
use Modules\Zones\Support\RevisionDiff;
use Spatie\QueryBuilder\AllowedFilter;
use Spatie\QueryBuilder\QueryBuilder;

/**
 * Public API v1 zones (docs/08). Same actions as the Web UI.
 *
 * @phpstan-import-type Diff from RevisionDiff
 */
final class ZoneController
{
    #[QueryParameter('filter[name]', 'Part of the zone name (case-insensitive).', type: 'string')]
    #[QueryParameter('filter[type]', 'native (all native), master (native with transfer on), slave, forward or stub; comma-separated = any.', type: 'string')]
    #[QueryParameter('filter[dnssec]', 'true or false.', type: 'boolean')]
    #[QueryParameter('filter[view]', 'View name or ULID; comma-separated = any of them (docs/14 §1).', type: 'string')]
    #[QueryParameter('sort', 'name, serial, type or updated_at; prefix "-" for descending. Default: name.', type: 'string')]
    #[QueryParameter('per_page', '1-200, default 50.', type: 'integer')]
    public function index(Request $request): AnonymousResourceCollection
    {
        $perPage = (int) ($request->validate(['per_page' => ['integer', 'between:1,200']])['per_page'] ?? 50);

        $zones = QueryBuilder::for(Zone::query()->visibleTo($request->user())->listed()->with('view'))
            ->allowedFilters(
                'name',
                AllowedFilter::callback('type', fn (Builder $query, mixed $value) => $query->scopes(['ofType' => [implode(',', (array) $value)]])),
                AllowedFilter::exact('dnssec', 'dnssec_enabled'),
                // docs/14 §1: view name or ULID (comma-separated = any of them).
                AllowedFilter::callback('view', function (Builder $query, mixed $value): void {
                    $keys = array_map(fn (mixed $v): string => strtolower((string) $v), (array) $value);
                    $query->whereIn('view_id', View::query()->whereIn('name', $keys)->orWhereIn('id', $keys)->select('id'));
                }),
            )
            ->allowedSorts('name', 'serial', 'type', 'updated_at')
            ->defaultSort('name')
            ->withCount('records')
            ->paginate($perPage)
            ->withQueryString();

        return ZoneResource::collection($zones);
    }

    /**
     * docs/16 C16: `type` accepts `master` (stored as native, requires `transfer_allow`); also `dnssec`, `masters`,
     * `forwarders`, `transfer_allow`, `tsig_key` (ULID or name), `cluster_ids` ([] = every cluster) and `in_catalog`.
     * docs/16 C26/C34: `template` (ULID or name of a record template), `publish_mode` (auto|manual), `critical`, `visibility`
     * (external|internal); `dnssec` absent = DnssecSettings::sign_new_zones for external native zones.
     */
    public function store(ZoneData $data, CreateZoneAction $create, Request $request): ZoneResource
    {
        // A freshly created model makes the resource answer 201.
        return ZoneResource::make($create->handle($data, $request->user()?->getKey())->loadCount('records'));
    }

    public function show(Zone $zone): ZoneResource
    {
        return ZoneResource::make($zone->loadCount('records'));
    }

    /**
     * `PUT /zones/{zone}` (docs/16 C16): partial update in one revision; absent keys are kept.
     */
    #[BodyParameter('soa_primary_ns', 'Native zones.', type: 'string')]
    #[BodyParameter('soa_admin_email', 'Native zones.', type: 'string')]
    #[BodyParameter('soa_refresh', 'Native zones, seconds.', type: 'integer')]
    #[BodyParameter('soa_retry', 'Native zones, seconds.', type: 'integer')]
    #[BodyParameter('soa_expire', 'Native zones, seconds.', type: 'integer')]
    #[BodyParameter('soa_minimum', 'Native zones, seconds.', type: 'integer')]
    #[BodyParameter('forwarders', 'Forward zones: 1-8 destinations.', type: 'array')]
    #[BodyParameter('masters', 'Stub and slave zones: 1-8 primaries (slave accepts tls://IP@name for XoT).', type: 'array')]
    #[BodyParameter('cluster_ids', 'Cluster ULIDs; [] = every cluster.', type: 'array')]
    #[BodyParameter('in_catalog', 'Member of the RFC 9432 catalog when eligible.', type: 'boolean')]
    #[BodyParameter('publish_mode', 'auto | manual (drafts wait for POST /zones/{zone}/publish).', type: 'string')]
    #[BodyParameter('critical', 'Publishing needs an approval by another user.', type: 'boolean')]
    #[BodyParameter('visibility', 'external | internal (zone class).', type: 'string')]
    public function update(Zone $zone, Request $request, UpdateZoneAction $update): ZoneResource
    {
        return ZoneResource::make($update->handle($zone, UpdateZoneAction::input($request), $request->user())->loadCount('records'));
    }

    /**
     * 204, or 200 `{meta: {warnings}}` when PTRs of its A/AAAA were kept (no permission on the reverse zone).
     */
    public function destroy(Zone $zone, DeleteZoneAction $delete, Request $request): Response|JsonResponse
    {
        $warnings = $delete->handle($zone, $request->user()?->getKey());

        return $warnings === [] ? response()->noContent() : response()->json(['meta' => ['warnings' => $warnings]]);
    }

    /**
     * `POST /zones/{zone}/dnssec` `{enabled, algorithm?, denial?}` (docs/12 §2.1).
     */
    #[BodyParameter('enabled', 'Sign (true) or unsign (false) the zone.', required: true, type: 'boolean')]
    #[BodyParameter('algorithm', '13 (ECDSA P-256) or 15 (Ed25519); changing it needs disable first.', type: 'integer')]
    #[BodyParameter('denial', 'nsec3 or nsec.', type: 'string')]
    public function dnssec(Zone $zone, Request $request, EnableDnssecAction $enable, DisableDnssecAction $disable): ZoneResource
    {
        return ZoneResource::make(ZoneSecurityController::toggleDnssec($zone, $request, $enable, $disable)->loadCount('records'));
    }

    /**
     * `PUT /zones/{zone}/transfer` `{transfer_allow?, also_notify?, tsig_key_id?}` (docs/12 §4).
     */
    #[BodyParameter('transfer_allow', 'Native zones: CIDRs allowed to AXFR/IXFR (up to 64).', type: 'array')]
    #[BodyParameter('also_notify', 'Native zones: IP[:port] NOTIFY targets.', type: 'array')]
    #[BodyParameter('tsig_key_id', 'TSIG key ULID (null = none).', type: 'string')]
    public function transfer(Zone $zone, Request $request, UpdateZoneTransferAction $update): ZoneResource
    {
        return ZoneResource::make($update->handle($zone, ZoneSecurityController::transferInput($request), $request->user()?->getKey())->loadCount('records'));
    }

    public function revisions(Zone $zone): AnonymousResourceCollection
    {
        return ZoneRevisionResource::collection($zone->revisions()->latest('serial')->limit(10)->get());
    }

    /**
     * `GET /zones/{zone}/revisions/{serial}/diff?against=` (docs/14 §2): base = `against` (default latest), target = {serial}.
     */
    #[QueryParameter('against', 'Base revision serial; default: the latest.', type: 'integer')]
    public function diff(Zone $zone, int $serial, Request $request): JsonResponse
    {
        ['serial' => $serial, 'against' => $against, 'diff' => $diff] = ZoneHistoryController::diffOf($zone, $serial, $request);

        return response()->json(['data' => [
            'serial' => $serial,
            'against' => $against,
            ...RevisionDiff::flat($diff),
            'soa' => $diff['soa'],
            'settings' => $diff['settings'],
        ]]);
    }

    /**
     * `POST /zones/{zone}/rollback {serial}` → new revision with the records/settings of {serial}.
     */
    #[BodyParameter('serial', 'Serial of the revision to restore.', required: true, type: 'integer')]
    public function rollback(Zone $zone, Request $request, RollbackZoneAction $rollback): JsonResponse
    {
        $serial = ZoneHistoryController::serialInput($request);
        $revision = $rollback->handle($zone, $serial, $request->user()?->getKey());

        return response()->json(['data' => ['serial' => $revision->serial, 'restored_from' => $serial]]);
    }

    /**
     * `POST /zones/{zone}/import {format, content, dry_run?=true}` (docs/14 §4).
     */
    #[BodyParameter('format', 'bind, json or yaml.', required: true, type: 'string')]
    #[BodyParameter('content', 'File text (up to 5 MB).', required: true, type: 'string')]
    #[BodyParameter('dry_run', 'Preview only (default true).', type: 'boolean')]
    #[BodyParameter('replace', 'Replace the zone records (default true); false only adds the new ones.', type: 'boolean')]
    #[BodyParameter('skip_soa_ns', 'Ignore the file SOA and apex NS (default false).', type: 'boolean')]
    public function import(Zone $zone, Request $request, ImportZoneAction $import): JsonResponse
    {
        $input = ZoneHistoryController::importInput($request);
        $result = $import->handle($zone, $input['format'], $input['content'], $input['dry_run'], $request->user()?->getKey(), options: $input['options']);

        return response()->json(['data' => self::importResult($input['dry_run'], $result)]);
    }

    /**
     * `POST /zones/import {format, content, dry_run?=true, name?, view?}`: new native zone from a file.
     */
    #[BodyParameter('format', 'bind, json or yaml.', required: true, type: 'string')]
    #[BodyParameter('content', 'File text (up to 5 MB).', required: true, type: 'string')]
    #[BodyParameter('dry_run', 'Preview only (default true).', type: 'boolean')]
    #[BodyParameter('replace', 'Replace the zone records (default true); false only adds the new ones.', type: 'boolean')]
    #[BodyParameter('skip_soa_ns', 'Ignore the file SOA and apex NS (default false).', type: 'boolean')]
    #[BodyParameter('name', 'Zone name; default: $ORIGIN / SOA owner / "name" of the file.', type: 'string')]
    #[BodyParameter('view', 'View name or ULID; default: default.', type: 'string')]
    public function importNew(Request $request, ImportZoneAction $import): JsonResponse
    {
        $input = ZoneHistoryController::importInput($request);
        $result = $import->handle(null, $input['format'], $input['content'], $input['dry_run'], $request->user()?->getKey(), $input['name'], $input['view'], $input['options']);

        return response()->json(['data' => [
            'zone_id' => $result['zone_id'],
            'name' => $result['name'],
            ...self::importResult($input['dry_run'], $result),
        ]], $input['dry_run'] ? 200 : 201);
    }

    /**
     * `GET /zones/{zone}/export?format=bind|json|yaml` → `{data: {format, content}}`.
     */
    #[QueryParameter('format', 'bind (default), json or yaml.', type: 'string')]
    public function export(Zone $zone, Request $request): JsonResponse
    {
        $format = ZoneHistoryController::formatInput($request);

        return response()->json(['data' => ['format' => $format, 'content' => ZoneHistoryController::exportText($zone, $format)]]);
    }

    /**
     * @param  array{serial: int|null, diff: Diff, warnings: list<string>}  $result
     * @return array<string, mixed>
     */
    private static function importResult(bool $dryRun, array $result): array
    {
        return ['dry_run' => $dryRun, ...RevisionDiff::flat($result['diff']), 'warnings' => $result['warnings'], 'serial' => $result['serial']];
    }
}
