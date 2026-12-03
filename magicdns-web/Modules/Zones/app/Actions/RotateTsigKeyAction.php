<?php

declare(strict_types=1);

namespace Modules\Zones\Actions;

use Illuminate\Support\Facades\DB;
use Modules\Core\Support\Secrets;
use Modules\Zones\Events\TsigKeyRotatedEvent;
use Modules\Zones\Models\TsigKey;
use Modules\Zones\Models\Zone;
use Modules\Zones\Models\ZoneUpdateGrant;

/**
 * TSIG rotation (docs/16 C37): new random secret (returned once, base64), `rotated_at` stamped, and every zone that
 * uses the key (transfer, slave masters, RFC 2136 grants) republished so the nodes get the new secret.
 */
final readonly class RotateTsigKeyAction
{
    public function __construct(private PublishZoneAction $publish) {}

    /**
     * @return array{secret: string, zones: list<string>} new secret (base64) and the republished zone names
     */
    public function handle(TsigKey $key, ?string $actorId = null): array
    {
        return DB::transaction(function () use ($key, $actorId): array {
            $raw = random_bytes(32);
            $key->forceFill(['secret' => Secrets::encrypt($raw, 'tsig:'.$key->id), 'rotated_at' => now()])->save();

            $zones = Zone::query()
                ->where(fn ($q) => $q->where('transfer_tsig_key_id', $key->id)->orWhere('tsig_key_id', $key->id)
                    ->orWhereIn('id', ZoneUpdateGrant::query()->where('tsig_key_id', $key->id)->select('zone_id')))
                ->orderBy('name')->get();
            foreach ($zones as $zone) {
                $this->publish->handle($zone, $actorId);
            }

            activity()->performedOn($key)->withProperties(['zones' => $zones->pluck('name')->all()])->log('tsig key rotated');
            DB::afterCommit(fn () => TsigKeyRotatedEvent::dispatch($key->id, $key->name));

            return ['secret' => base64_encode($raw), 'zones' => $zones->pluck('name')->values()->all()];
        });
    }
}
