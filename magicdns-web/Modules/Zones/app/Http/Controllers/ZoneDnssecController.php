<?php

declare(strict_types=1);

namespace Modules\Zones\Http\Controllers;

use Illuminate\Http\JsonResponse;
use Illuminate\Http\RedirectResponse;
use Illuminate\Http\Request;
use Illuminate\Validation\Rule;
use Modules\Zones\Actions\ManageDnssecKeysAction;
use Modules\Zones\Actions\SubmitDsAction;
use Modules\Zones\Enums\DnssecKeyRole;
use Modules\Zones\Enums\DnssecKeyState;
use Modules\Zones\Models\DnssecKey;
use Modules\Zones\Models\Zone;
use Modules\Zones\Support\DnssecPolicy;

/**
 * Per-zone DNSSEC policy and keys (docs/16 C35), Web and API v1: policy, rotate now, HSM/offline KSK import, offline
 * RRSIG import and DS submission by EPP.
 */
final class ZoneDnssecController
{
    /**
     * Zone page props / `GET /zones/{zone}/dnssec`.
     *
     * @return array<string, mixed>
     */
    public static function state(Zone $zone): array
    {
        return [
            'enabled' => $zone->dnssec_enabled,
            'policy' => DnssecPolicy::of($zone),
            'ds' => $zone->dsRecords(),
            'ds_sha384' => $zone->dsRecords(4),
            'ds_submitted_at' => $zone->ds_submitted_at?->toIso8601String(),
            // Live keys plus Double-DS KSKs that only have a DS at the parent.
            'keys' => $zone->dnssecKeys()->where('state', '!=', DnssecKeyState::Retired)->orderBy('created_at')->orderBy('id')->get()->map(fn (DnssecKey $k): array => self::key($k))->values()->all(),
        ];
    }

    /**
     * @return array<string, mixed>
     */
    public static function key(DnssecKey $key): array
    {
        return [
            'id' => $key->id,
            'zone_id' => $key->zone_id,
            'role' => $key->role->value,
            'algorithm' => $key->algorithm->value,
            'key_tag' => $key->key_tag,
            'state' => $key->state->value,
            'storage' => $key->storage,
            // The HSM label is not a secret; database keys never leave the envelope.
            'label' => $key->storage === 'pkcs11' ? $key->getRawOriginal('private_key') : null,
            'published_at' => $key->published_at?->toIso8601String(),
            'activated_at' => $key->activated_at?->toIso8601String(),
            'inactive_at' => $key->inactive_at?->toIso8601String(),
        ];
    }

    public function policy(Zone $zone, Request $request, ManageDnssecKeysAction $action): RedirectResponse
    {
        $action->policy($zone, $request->validate(DnssecPolicy::rules('sometimes')), $request->user()?->getKey());

        return back()->with('success', __('DNSSEC policy saved.'));
    }

    public function rotate(Zone $zone, Request $request, ManageDnssecKeysAction $action): RedirectResponse
    {
        $action->rotate($zone, self::role($request), $request->user()?->getKey());

        return back()->with('success', __('New key pre-published.'));
    }

    public function importKey(Zone $zone, Request $request, ManageDnssecKeysAction $action): RedirectResponse
    {
        $data = self::keyInput($request);
        $action->importKsk($zone, $data['storage'], $data['dnskey'], $data['label'] ?? null, $request->user()?->getKey());

        return back()->with('success', __('KSK imported.'));
    }

    public function importSignature(Zone $zone, Request $request, ManageDnssecKeysAction $action): RedirectResponse
    {
        $action->importSignature($zone, self::signatureInput($request), $request->user()?->getKey());

        return back()->with('success', __('Signature imported.'));
    }

    public function submitDs(Zone $zone, Request $request, SubmitDsAction $submit): RedirectResponse
    {
        $submit->handle($zone, $request->user()?->getKey());

        return back()->with('success', __('DS sent to the registry.'));
    }

    public function apiShow(Zone $zone): JsonResponse
    {
        return response()->json(['data' => self::state($zone)]);
    }

    public function apiPolicy(Zone $zone, Request $request, ManageDnssecKeysAction $action): JsonResponse
    {
        $zone = $action->policy($zone, $request->validate(DnssecPolicy::rules('sometimes')), $request->user()?->getKey());

        return response()->json(['data' => self::state($zone)]);
    }

    public function apiRotate(Zone $zone, Request $request, ManageDnssecKeysAction $action): JsonResponse
    {
        $action->rotate($zone, self::role($request), $request->user()?->getKey());

        return response()->json(['data' => self::state($zone->refresh())], 201);
    }

    public function apiImportKey(Zone $zone, Request $request, ManageDnssecKeysAction $action): JsonResponse
    {
        $data = self::keyInput($request);
        $key = $action->importKsk($zone, $data['storage'], $data['dnskey'], $data['label'] ?? null, $request->user()?->getKey());

        return response()->json(['data' => self::key($key)], 201);
    }

    public function apiImportSignature(Zone $zone, Request $request, ManageDnssecKeysAction $action): JsonResponse
    {
        $action->importSignature($zone, self::signatureInput($request), $request->user()?->getKey());

        return response()->json(['data' => self::state($zone->refresh())], 201);
    }

    public function apiSubmitDs(Zone $zone, Request $request, SubmitDsAction $submit): JsonResponse
    {
        return response()->json(['data' => ['ds' => $submit->handle($zone, $request->user()?->getKey())]]);
    }

    private static function role(Request $request): DnssecKeyRole
    {
        return DnssecKeyRole::from($request->validate(['role' => ['required', Rule::in(['ksk', 'zsk'])]])['role']);
    }

    /**
     * @return array{storage: string, dnskey: string, label?: string|null}
     */
    private static function keyInput(Request $request): array
    {
        /** @var array{storage: string, dnskey: string, label?: string|null} */
        return $request->validate([
            'storage' => ['required', Rule::in(['pkcs11', 'offline'])],
            'dnskey' => ['required', 'string', 'max:4096'],
            'label' => ['nullable', 'string', 'max:255'],
        ]);
    }

    private static function signatureInput(Request $request): string
    {
        return (string) $request->validate(['rrsig' => ['required', 'string', 'max:4096']])['rrsig'];
    }
}
