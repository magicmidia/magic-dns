<?php

declare(strict_types=1);

namespace Modules\Zones\Support;

use Carbon\CarbonInterface;
use Modules\Core\Contracts\ExpiringItems;
use Modules\Core\Settings\SecuritySettings;
use Modules\Zones\Models\DnssecKey;
use Modules\Zones\Models\TsigKey;
use Modules\Zones\Settings\DnssecSettings;

/**
 * `expiring` notification items of Zones (docs/16 C39): active ZSKs due for rotation (activation + ZSK lifetime, as
 * the `dnssec_key_expiring` detector) and TSIG keys due for rotation (last rotation or creation + rotation days).
 */
final class ExpiringZoneKeys implements ExpiringItems
{
    public function between(CarbonInterface $from, CarbonInterface $to): array
    {
        $zskDays = app(DnssecSettings::class)->zsk_rotation_days;
        $tsigDays = app(SecuritySettings::class)->tsig_rotation_days;
        $items = [];

        $keys = DnssecKey::query()->with('zone:id,name,dnssec_enabled')->where('role', 'zsk')->where('state', 'active')->whereNull('inactive_at')
            ->whereBetween('activated_at', [$from->copy()->subDays($zskDays), $to->copy()->subDays($zskDays)])->get();
        foreach ($keys as $key) {
            if ($key->zone === null || ! $key->zone->dnssec_enabled || $key->activated_at === null) {
                continue;
            }
            $items[] = [
                'key' => 'dnssec:'.$key->id,
                'title' => __('DNSSEC key :tag of :zone', ['tag' => (string) $key->key_tag, 'zone' => rtrim($key->zone->name, '.')]),
                'expires_at' => $key->activated_at->copy()->addDays($zskDays),
                'url' => url('/zones/'.$key->zone_id),
            ];
        }

        foreach (TsigKey::query()->get(['id', 'name', 'created_at', 'rotated_at']) as $tsig) {
            $due = ($tsig->rotated_at ?? $tsig->created_at)?->copy()->addDays($tsigDays);
            if ($due !== null && $due->betweenIncluded($from, $to)) {
                $items[] = ['key' => 'tsig:'.$tsig->id, 'title' => __('TSIG key :name', ['name' => $tsig->name]), 'expires_at' => $due, 'url' => url('/security/tsig-keys')];
            }
        }

        return $items;
    }
}
