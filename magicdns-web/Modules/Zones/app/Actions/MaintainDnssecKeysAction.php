<?php

declare(strict_types=1);

namespace Modules\Zones\Actions;

use Illuminate\Support\Carbon;
use Modules\Zones\Enums\DnssecKeyRole;
use Modules\Zones\Enums\DnssecKeyState;
use Modules\Zones\Models\DnssecKey;
use Modules\Zones\Models\Zone;
use Modules\Zones\Settings\DnssecSettings;

/**
 * ZSK pre-publish rollover (docs/12 §2.1): every DnssecSettings::zsk_rotation_days (90) a new ZSK is `published`;
 * 2 days later it becomes `active` and the old one stops signing but stays in the DNSKEY RRset (`published` +
 * `inactive_at`) until the largest TTL of the zone has passed (docs/16 C35: signatures cached by resolvers must still
 * validate), then it is `retired`. CSK zones have no ZSK; `auto_rotate` off keeps the current ZSK (manual "rotate
 * now" still works). Returns true when the key set changed (the caller publishes).
 */
final readonly class MaintainDnssecKeysAction
{
    public const PUBLISH_DAYS = 2;

    public function __construct(private GenerateDnssecKeyAction $generate) {}

    public function handle(Zone $zone, ?Carbon $now = null): bool
    {
        $now ??= now();
        if ($zone->dnssec_key_model === 'csk') {
            return false;
        }
        $settings = app(DnssecSettings::class);
        $retireAfter = $this->maxTtl($zone);
        $zsks = $zone->liveDnssecKeys()->where('role', DnssecKeyRole::Zsk)->get();
        $active = $zsks->first(fn (DnssecKey $k): bool => $k->state === DnssecKeyState::Active);
        $incoming = $zsks->first(fn (DnssecKey $k): bool => $k->state === DnssecKeyState::Published && $k->inactive_at === null);
        $changed = false;

        foreach ($zsks as $key) {
            if ($key->inactive_at?->lte($now->copy()->subSeconds($retireAfter))) {
                $key->fill(['state' => DnssecKeyState::Retired, 'retired_at' => $now])->save();
                $changed = true;
            }
        }

        if ($incoming !== null && $incoming->published_at?->lte($now->copy()->subDays(self::PUBLISH_DAYS))) {
            $active?->fill(['state' => DnssecKeyState::Published, 'inactive_at' => $now])->save();
            $incoming->fill(['state' => DnssecKeyState::Active, 'activated_at' => $now])->save();

            return true;
        }

        $due = $settings->auto_rotate && $active?->activated_at?->lte($now->copy()->subDays($settings->zsk_rotation_days));
        if ($incoming === null && ($active === null || $due)) {
            $this->generate->handle($zone, DnssecKeyRole::Zsk, $active === null ? DnssecKeyState::Active : DnssecKeyState::Published);

            return true;
        }

        return $changed;
    }

    /**
     * Largest TTL a resolver may cache a signature for: records, DNSKEY and negative answers (SOA minimum).
     */
    private function maxTtl(Zone $zone): int
    {
        return max((int) $zone->records()->where('disabled', false)->max('ttl'), $zone->dnssec_dnskey_ttl, $zone->soa_minimum);
    }
}
