<?php

declare(strict_types=1);

namespace Modules\Zones\Http\Controllers\Api;

use Dedoc\Scramble\Attributes\BodyParameter;
use Dedoc\Scramble\Attributes\QueryParameter;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use Illuminate\Http\Resources\Json\AnonymousResourceCollection;
use Illuminate\Http\Response;
use Modules\Core\Settings\GeneralSettings;
use Modules\Zones\Actions\DeleteRecordAction;
use Modules\Zones\Actions\UpsertRecordAction;
use Modules\Zones\Data\RecordData;
use Modules\Zones\Http\Resources\RecordResource;
use Modules\Zones\Models\Record;
use Modules\Zones\Models\Zone;
use Spatie\QueryBuilder\AllowedFilter;
use Spatie\QueryBuilder\QueryBuilder;

/**
 * Public API v1 records (docs/08). Validation (RfcRecordValidator) and publishing come from UpsertRecordAction.
 */
final class RecordController
{
    #[QueryParameter('filter[type]', 'Exact record type (A, MX...).', type: 'string')]
    #[QueryParameter('filter[name]', 'Part of the owner name.', type: 'string')]
    #[QueryParameter('filter[content]', 'Part of the content.', type: 'string')]
    #[QueryParameter('filter[disabled]', 'true or false.', type: 'boolean')]
    #[QueryParameter('sort', 'name, type, ttl, content or created_at; prefix "-" for descending. Default: name,type.', type: 'string')]
    public function index(Zone $zone): AnonymousResourceCollection
    {
        $records = QueryBuilder::for($zone->records())
            ->allowedFilters(AllowedFilter::exact('type'), 'name', 'content', AllowedFilter::exact('disabled'))
            ->allowedSorts('name', 'type', 'ttl', 'content', 'created_at')
            ->defaultSort('name', 'type')
            ->get();

        return RecordResource::collection($records);
    }

    #[BodyParameter('type', 'A, AAAA, CNAME, NS, MX, TXT, SRV, CAA, PTR, NAPTR, DS, DNSKEY, TLSA, SSHFP, SVCB, HTTPS or ALIAS.', required: true, type: 'string')]
    #[BodyParameter('name', 'Owner: "@", relative ("www") or absolute inside the zone.', required: true, type: 'string')]
    #[BodyParameter('content', 'Presentation format of docs/14 §3.', required: true, type: 'string')]
    #[BodyParameter('ttl', 'Seconds; default: configured default TTL.', type: 'integer')]
    #[BodyParameter('priority', 'MX and SRV only (0-65535).', type: 'integer')]
    #[BodyParameter('disabled', 'Kept but not published.', type: 'boolean')]
    #[BodyParameter('comment', 'Up to 255 characters.', type: 'string')]
    #[BodyParameter('ptr', 'A/AAAA: true creates/updates the PTR in the reverse zone of the same view, false removes it.', type: 'boolean')]
    public function store(Zone $zone, Request $request, UpsertRecordAction $upsert): RecordResource
    {
        $warnings = [];
        $record = $upsert->handle($zone, $this->data($request), actorId: $request->user()?->getKey(), warnings: $warnings);

        // A freshly created model makes the resource answer 201.
        return self::withWarnings(RecordResource::make($record), $warnings);
    }

    #[BodyParameter('type', 'A, AAAA, CNAME, NS, MX, TXT, SRV, CAA, PTR, NAPTR, DS, DNSKEY, TLSA, SSHFP, SVCB, HTTPS or ALIAS.', required: true, type: 'string')]
    #[BodyParameter('name', 'Owner: "@", relative ("www") or absolute inside the zone.', required: true, type: 'string')]
    #[BodyParameter('content', 'Presentation format of docs/14 §3.', required: true, type: 'string')]
    #[BodyParameter('ttl', 'Seconds; default: configured default TTL.', type: 'integer')]
    #[BodyParameter('priority', 'MX and SRV only (0-65535).', type: 'integer')]
    #[BodyParameter('disabled', 'Kept but not published.', type: 'boolean')]
    #[BodyParameter('comment', 'Up to 255 characters.', type: 'string')]
    #[BodyParameter('ptr', 'A/AAAA: true creates/updates the PTR in the reverse zone of the same view, false removes it.', type: 'boolean')]
    public function update(Zone $zone, Record $record, Request $request, UpsertRecordAction $upsert): RecordResource
    {
        $warnings = [];
        $record = $upsert->handle($zone, $this->data($request), $record, $request->user()?->getKey(), $warnings);

        return self::withWarnings(RecordResource::make($record), $warnings);
    }

    /**
     * `ptr: true` without a covering reverse zone answers `meta.warnings` (docs/14 §3).
     *
     * @param  list<string>  $warnings
     */
    private static function withWarnings(RecordResource $resource, array $warnings): RecordResource
    {
        return $warnings === [] ? $resource : $resource->additional(['meta' => ['warnings' => $warnings]]);
    }

    /**
     * 204, or 200 `{meta: {warnings}}` when the linked PTR could not be removed (no permission on the reverse zone).
     */
    public function destroy(Zone $zone, Record $record, DeleteRecordAction $delete, Request $request): Response|JsonResponse
    {
        $warnings = [];
        $delete->handle($record, $request->user()?->getKey(), $warnings, $request->boolean('publish_now'));

        return $warnings === [] ? response()->noContent() : response()->json(['meta' => ['warnings' => $warnings]]);
    }

    private function data(Request $request): RecordData
    {
        // ttl is optional in the API: same configured default the UI form pre-fills.
        $request->mergeIfMissing(['ttl' => app(GeneralSettings::class)->default_ttl]);

        return RecordData::from($request);
    }
}
