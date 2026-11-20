<?php

declare(strict_types=1);

namespace Modules\Zones\Actions;

use Illuminate\Support\Carbon;
use Modules\Zones\Enums\DnssecKeyRole;
use Modules\Zones\Enums\DnssecKeyState;
use Modules\Zones\Models\DnssecKey;
use Modules\Zones\Models\Zone;

/**
 * ZSK pre-publish rollover (docs/12 §2.1): every 90 days a new ZSK is `published`; 2 days later it becomes `active`
 * and the old one stops signing but stays in the DNSKEY RRset (`published` + `inactive_at`); 2 days after that it is
 * `retired`. Returns true when the key set changed (the caller publishes).
 */
final readonly class MaintainDnssecKeysAction
{
    public const ZSK_LIFETIME_DAYS = 90;

    public const PUBLISH_DAYS = 2;

    public const RETIRE_DAYS = 2;

    public function __construct(private GenerateDnssecKeyAction $generate) {}

    public function handle(Zone $zone, ?Carbon $now = null): bool
    {
        $now ??= now();
        $zsks = $zone->liveDnssecKeys()->where('role', DnssecKeyRole::Zsk)->get();
        $active = $zsks->first(fn (DnssecKey $k): bool => $k->state === DnssecKeyState::Active);
        $incoming = $zsks->first(fn (DnssecKey $k): bool => $k->state === DnssecKeyState::Published && $k->inactive_at === null);
        $changed = false;

        foreach ($zsks as $key) {
            if ($key->inactive_at?->lte($now->copy()->subDays(self::RETIRE_DAYS))) {
                $key->fill(['state' => DnssecKeyState::Retired, 'retired_at' => $now])->save();
                $changed = true;
            }
        }

        if ($incoming !== null && $incoming->published_at?->lte($now->copy()->subDays(self::PUBLISH_DAYS))) {
            $active?->fill(['state' => DnssecKeyState::Published, 'inactive_at' => $now])->save();
            $incoming->fill(['state' => DnssecKeyState::Active, 'activated_at' => $now])->save();

            return true;
        }

        if ($incoming === null && ($active === null || $active->activated_at?->lte($now->copy()->subDays(self::ZSK_LIFETIME_DAYS)))) {
            $this->generate->handle($zone, DnssecKeyRole::Zsk, $active === null ? DnssecKeyState::Active : DnssecKeyState::Published);

            return true;
        }

        return $changed;
    }
}
