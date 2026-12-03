<?php

declare(strict_types=1);

namespace Modules\Zones\Actions;

use Illuminate\Support\Carbon;
use Illuminate\Support\Collection;
use Illuminate\Validation\ValidationException;
use Modules\Zones\Enums\DnssecKeyRole;
use Modules\Zones\Enums\DnssecKeyState;
use Modules\Zones\Models\DnssecKey;
use Modules\Zones\Models\EppRegistry;
use Modules\Zones\Models\Zone;
use Modules\Zones\Settings\DnssecSettings;
use Modules\Zones\Support\ParentDsLookup;

/**
 * Key rollovers (docs/12 §2.1, docs/16 C35, RFC 7583). Returns true when the key set changed (the caller publishes).
 *
 * ZSK, every DnssecSettings::zsk_rotation_days, by `zsk_method`:
 * - `pre_publish`: the new ZSK is `published`; 2 days later it becomes `active` and the old one stops signing but
 *   stays in the DNSKEY RRset (`published` + `inactive_at`);
 * - `double_signature`: the new ZSK is `active` at once and the old one keeps signing (`active` + `inactive_at`).
 * Either way the old ZSK is `retired` once the largest TTL of the zone has passed (signatures cached by resolvers must
 * still validate). CSK zones have no ZSK.
 *
 * KSK (or CSK) with `auto_rotate`, double-KSK (`ksk_method = double_signature`): every `ksk_rotation_days` a second
 * active KSK signs the DNSKEY RRset (its DS is shown, sent by EPP or published as CDS). The old KSK leaves
 * (`inactive_at`) once the new one has been out for the largest TTL and either the parent publishes its DS
 * (`wait_for_ds`) or DS_WAIT_DAYS passed; it is `retired` after the parent's DS TTL. Manual rollovers
 * (RollKskAction) are finished the same way.
 *
 * KSK with `auto_rotate`, Double-DS (`ksk_method = double_ds`, RFC 7583 §3.3.2): every `ksk_rotation_days` a new KSK
 * is generated `ds_only` (outside the DNSKEY RRset) and the DS set {old, new} goes to the parent (EPP when a registry
 * serves the zone, else the zone page shows it). Once the parent has the new DS (`wait_for_ds`, or DS_WAIT_DAYS after
 * an EPP submission or the key creation) and the DS TTL passed, the keys swap: the new KSK becomes `active` and the old
 * one `ds_only` + `inactive_at`. After the largest TTL its DS is withdrawn (EPP or the zone page) and it is `retired`.
 * Only `database` KSKs are generated here.
 */
final readonly class MaintainDnssecKeysAction
{
    public const PUBLISH_DAYS = 2;

    /** Without `wait_for_ds`: time given to the operator/registry to put the new DS at the parent. */
    public const DS_WAIT_DAYS = 7;

    /** shortcut: assumes the parent's DS TTL is ≤ 1 day (most TLDs), upgrade by keeping the TTL the lookup sees. */
    public const DS_TTL = 86_400;

    public function __construct(private GenerateDnssecKeyAction $generate, private ParentDsLookup $parentDs, private SubmitDsAction $submitDs) {}

    public function handle(Zone $zone, ?Carbon $now = null): bool
    {
        $now ??= now();
        $settings = app(DnssecSettings::class);
        $maxTtl = $this->maxTtl($zone);
        $kskChanged = $this->ksk($zone, $settings, $now, $maxTtl);

        return ($zone->dnssec_key_model !== 'csk' && $this->zsk($zone, $settings, $now, $maxTtl)) || $kskChanged;
    }

    /**
     * New ZSK by `zsk_method` (also "rotate now"); $active = the ZSK signing today, null when there is none.
     */
    public function startZskRollover(Zone $zone, ?DnssecKey $active, ?Carbon $now = null): void
    {
        if ($active !== null && app(DnssecSettings::class)->zsk_method === 'double_signature') {
            $this->generate->handle($zone, DnssecKeyRole::Zsk, DnssecKeyState::Active);
            $active->fill(['inactive_at' => $now ?? now()])->save();

            return;
        }
        $this->generate->handle($zone, DnssecKeyRole::Zsk, $active === null ? DnssecKeyState::Active : DnssecKeyState::Published);
    }

    private function zsk(Zone $zone, DnssecSettings $settings, Carbon $now, int $retireAfter): bool
    {
        $zsks = $zone->liveDnssecKeys()->where('role', DnssecKeyRole::Zsk)->get();
        $active = $zsks->first(fn (DnssecKey $k): bool => $k->state === DnssecKeyState::Active && $k->inactive_at === null);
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
            $this->startZskRollover($zone, $active, $now);

            return true;
        }

        return $changed;
    }

    private function ksk(Zone $zone, DnssecSettings $settings, Carbon $now, int $maxTtl): bool
    {
        if (! $settings->auto_rotate) {
            return false;
        }
        $active = $zone->liveDnssecKeys()->where('role', DnssecKeyRole::Ksk)->where('state', DnssecKeyState::Active)->get();
        $dsOnly = $zone->dnssecKeys()->where('role', DnssecKeyRole::Ksk)->where('state', DnssecKeyState::DsOnly)->orderBy('created_at')->get();
        $changed = false;

        // Double-DS: the outgoing KSK left the DNSKEY RRset; once caches dropped it, its DS goes too.
        foreach ($dsOnly->filter(fn (DnssecKey $k): bool => $k->inactive_at !== null) as $key) {
            if ($key->inactive_at?->lte($now->copy()->subSeconds($maxTtl))) {
                $key->fill(['state' => DnssecKeyState::Retired, 'retired_at' => $now])->save();
                $this->sendDs($zone);
                activity()->performedOn($zone)->withProperties(['key_tag' => $key->key_tag])->log('dnssec ksk rollover finished');
            }
        }

        // Leaving KSKs go once every resolver dropped the DS set that pointed only at them.
        foreach ($active as $key) {
            if ($key->inactive_at?->lte($now->copy()->subSeconds(max($maxTtl, self::DS_TTL)))) {
                $key->fill(['state' => DnssecKeyState::Retired, 'retired_at' => $now])->save();
                $changed = true;
            }
        }

        $current = $active->filter(fn (DnssecKey $k): bool => $k->inactive_at === null)->values();
        $incoming = $dsOnly->first(fn (DnssecKey $k): bool => $k->inactive_at === null);
        if ($incoming !== null) {
            return $this->doubleDs($zone, $settings, $now, $incoming, $current) || $changed;
        }
        if ($current->count() > 1) {
            /** @var DnssecKey $newest */
            $newest = $current->last();
            $out = $newest->activated_at;
            $ready = $out !== null && $out->lte($now->copy()->subSeconds($maxTtl)) && ($settings->wait_for_ds
                ? in_array($newest->key_tag, $this->parentDs->keyTags($zone->name) ?? [], true)
                : $out->lte($now->copy()->subDays(self::DS_WAIT_DAYS)));
            if ($ready) {
                // Still in the DNSKEY RRset and signing it: the key set the gateway sees does not change yet.
                $current->reject(fn (DnssecKey $k): bool => $k->is($newest))->each(fn (DnssecKey $k) => $k->fill(['inactive_at' => $now])->save());
                activity()->performedOn($zone)->withProperties(['key_tag' => $newest->key_tag])->log('dnssec ksk rollover confirmed');
            }

            return $changed;
        }

        $only = $current->first();
        $due = $only?->activated_at?->lte($now->copy()->subDays($settings->ksk_rotation_days));
        if ($due && $active->count() === 1 && $zone->dnssec_key_storage === 'database') {
            if ($settings->ksk_method === 'double_signature') {
                $this->generate->handle($zone, DnssecKeyRole::Ksk, DnssecKeyState::Active);
                activity()->performedOn($zone)->log('dnssec ksk rollover started');

                return true;
            }
            // Double-DS: only the DS set changes; the gateway's key set stays as it is.
            $key = $this->generate->handle($zone, DnssecKeyRole::Ksk, DnssecKeyState::DsOnly);
            $key->fill(['published_at' => null])->save();
            $this->sendDs($zone);
            activity()->performedOn($zone)->withProperties(['key_tag' => $key->key_tag])->log('dnssec ksk rollover started');
        }

        return $changed;
    }

    /**
     * Double-DS, incoming KSK: confirm its DS at the parent, then swap it with the active KSK(s) after the DS TTL.
     *
     * @param  Collection<int, DnssecKey>  $current  active KSKs not already leaving
     */
    private function doubleDs(Zone $zone, DnssecSettings $settings, Carbon $now, DnssecKey $incoming, Collection $current): bool
    {
        if ($incoming->published_at === null) {
            // Without the lookup, an EPP zone counts the wait from a successful submission (a refused one never swaps).
            $sentAt = EppRegistry::forZone($zone->name) === null ? $incoming->created_at : $zone->ds_submitted_at;
            $atParent = $settings->wait_for_ds
                ? in_array($incoming->key_tag, $this->parentDs->keyTags($zone->name) ?? [], true)
                : $sentAt !== null && $sentAt->gte($incoming->created_at ?? $now) && $sentAt->lte($now->copy()->subDays(self::DS_WAIT_DAYS));
            if ($atParent) {
                $incoming->fill(['published_at' => $now])->save();
            }

            return false;
        }
        if ($incoming->published_at->gt($now->copy()->subSeconds(self::DS_TTL))) {
            return false;
        }
        $current->each(fn (DnssecKey $k) => $k->fill(['state' => DnssecKeyState::DsOnly, 'inactive_at' => $now])->save());
        $incoming->fill(['state' => DnssecKeyState::Active, 'activated_at' => $now])->save();
        activity()->performedOn($zone)->withProperties(['key_tag' => $incoming->key_tag])->log('dnssec ksk rollover confirmed');

        return true;
    }

    /**
     * Pushes the current DS set by EPP when a registry serves the zone; otherwise the zone page shows it to the operator.
     */
    private function sendDs(Zone $zone): void
    {
        if (EppRegistry::forZone($zone->name) === null) {
            return;
        }
        try {
            $this->submitDs->handle($zone);
        } catch (ValidationException $e) {
            activity()->performedOn($zone)->withProperties(['error' => $e->getMessage()])->log('dnssec ds submit failed');
        }
    }

    /**
     * Largest TTL a resolver may cache a signature for: records, DNSKEY and negative answers (SOA minimum).
     */
    private function maxTtl(Zone $zone): int
    {
        return max((int) $zone->records()->where('disabled', false)->max('ttl'), $zone->dnssec_dnskey_ttl, $zone->soa_minimum);
    }
}
