<?php

declare(strict_types=1);

namespace Modules\Zones\Http\Controllers;

use Dedoc\Scramble\Attributes\BodyParameter;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\RedirectResponse;
use Illuminate\Http\Request;
use Modules\Core\Settings\SecuritySettings;
use Modules\Zones\Actions\SaveZoneUpdateGrantsAction;
use Modules\Zones\Models\Zone;
use Modules\Zones\Models\ZoneUpdateGrant;

/**
 * RFC 2136 grants of a native zone (docs/16 C3): Web (`PUT zones/{zone}/update-grants`) and API v1
 * (`GET/PUT /api/v1/zones/{zone}/update-grants`). The secret of the key is never returned.
 */
final class ZoneUpdateGrantController
{
    /**
     * @return list<array{id: string, tsig_key_id: string, tsig_key: string, types: list<string>, default_types: bool, name_suffix: string|null}>
     */
    public static function grants(Zone $zone): array
    {
        return $zone->updateGrants()->with('tsigKey:id,name')->orderBy('created_at')->orderBy('id')->get()
            ->map(fn (ZoneUpdateGrant $g): array => [
                'id' => $g->id,
                'tsig_key_id' => $g->tsig_key_id,
                'tsig_key' => (string) $g->tsigKey?->name,
                'types' => $g->allowedTypes(),
                'default_types' => $g->types === null,
                'name_suffix' => $g->name_suffix,
            ])->values()->all();
    }

    public function update(Zone $zone, Request $request, SaveZoneUpdateGrantsAction $save): RedirectResponse
    {
        $save->handle($zone, self::input($request), $request->user()?->getKey());

        return back()->with('success', __('Dynamic update grants saved.'));
    }

    /**
     * `{data: [grants], meta: {dynamic_update_enabled}}`.
     */
    public function apiIndex(Zone $zone): JsonResponse
    {
        return response()->json(['data' => self::grants($zone), 'meta' => ['dynamic_update_enabled' => app(SecuritySettings::class)->dynamic_update_enabled]]);
    }

    /**
     * Replaces every grant of the zone; a change publishes a new revision.
     */
    #[BodyParameter('grants', 'List of {tsig_key (ULID or name), types? ([] = A, AAAA, CNAME, PTR, TXT, SRV), name_suffix? (name at or below which updates are allowed; empty = whole zone)}; [] = no dynamic update.', required: true, type: 'array')]
    public function apiUpdate(Zone $zone, Request $request, SaveZoneUpdateGrantsAction $save): JsonResponse
    {
        $save->handle($zone, self::input($request), $request->user()?->getKey());

        return $this->apiIndex($zone->refresh());
    }

    /**
     * @return list<array{tsig_key?: mixed, types?: mixed, name_suffix?: mixed}>
     */
    private static function input(Request $request): array
    {
        $data = $request->validate([
            'grants' => ['present', 'array', 'max:32'],
            'grants.*.tsig_key' => ['required', 'string', 'max:255'],
            'grants.*.types' => ['nullable', 'array', 'max:20'],
            'grants.*.types.*' => ['string', 'max:16'],
            'grants.*.name_suffix' => ['nullable', 'string', 'max:255'],
        ]);

        return array_values($data['grants']);
    }
}
