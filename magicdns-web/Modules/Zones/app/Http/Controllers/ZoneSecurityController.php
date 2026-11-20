<?php

declare(strict_types=1);

namespace Modules\Zones\Http\Controllers;

use Illuminate\Http\RedirectResponse;
use Illuminate\Http\Request;
use Illuminate\Validation\Rule;
use Modules\Zones\Actions\DisableDnssecAction;
use Modules\Zones\Actions\EnableDnssecAction;
use Modules\Zones\Actions\RollKskAction;
use Modules\Zones\Actions\UpdateZoneTransferAction;
use Modules\Zones\Enums\DnssecAlgorithm;
use Modules\Zones\Enums\DnssecDenial;
use Modules\Zones\Models\Zone;

/**
 * DNSSEC and transfer settings of a zone (docs/12 §2.1, §4); `zones.manage`.
 */
final class ZoneSecurityController
{
    public function dnssec(Zone $zone, Request $request, EnableDnssecAction $enable, DisableDnssecAction $disable): RedirectResponse
    {
        self::toggleDnssec($zone, $request, $enable, $disable);

        return back()->with('success', $zone->refresh()->dnssec_enabled ? __('DNSSEC enabled.') : __('DNSSEC disabled.'));
    }

    /**
     * Shared with the API: `{enabled, algorithm?, denial?}`.
     */
    public static function toggleDnssec(Zone $zone, Request $request, EnableDnssecAction $enable, DisableDnssecAction $disable): Zone
    {
        $data = $request->validate([
            'enabled' => ['required', 'boolean'],
            'algorithm' => ['sometimes', 'integer', Rule::enum(DnssecAlgorithm::class)],
            'denial' => ['sometimes', 'string', Rule::enum(DnssecDenial::class)],
        ]);
        $actor = $request->user()?->getKey();

        return $request->boolean('enabled')
            ? $enable->handle(
                $zone,
                isset($data['algorithm']) ? DnssecAlgorithm::from((int) $data['algorithm']) : $zone->dnssec_algorithm,
                isset($data['denial']) ? DnssecDenial::from($data['denial']) : $zone->dnssec_denial,
                $actor,
            )
            : $disable->handle($zone, $actor);
    }

    public function startKskRollover(Zone $zone, Request $request, RollKskAction $roll): RedirectResponse
    {
        $roll->start($zone, $request->user()?->getKey());

        return back()->with('success', __('New KSK published. Send the new DS to the registrar, then confirm.'));
    }

    public function confirmKskRollover(Zone $zone, Request $request, RollKskAction $roll): RedirectResponse
    {
        $roll->confirm($zone, $request->user()?->getKey());

        return back()->with('success', __('KSK rollover completed.'));
    }

    public function transfer(Zone $zone, Request $request, UpdateZoneTransferAction $update): RedirectResponse
    {
        $update->handle($zone, self::transferInput($request), $request->user()?->getKey());

        return back()->with('success', __('Transfer settings updated.'));
    }

    /**
     * @return array{transfer_allow?: mixed, also_notify?: mixed, tsig_key_id?: mixed}
     */
    public static function transferInput(Request $request): array
    {
        return $request->validate([
            'transfer_allow' => ['nullable', 'array', 'max:64'],
            'transfer_allow.*' => ['nullable', 'string', 'max:64'],
            'also_notify' => ['nullable', 'array', 'max:8'],
            'also_notify.*' => ['nullable', 'string', 'max:64'],
            'tsig_key_id' => ['nullable', 'string', 'max:26'],
        ]);
    }
}
