<?php

declare(strict_types=1);

namespace Modules\Zones\Actions;

use Illuminate\Validation\ValidationException;
use Modules\Zones\Models\TsigKey;
use Modules\Zones\Models\Zone;
use Modules\Zones\Models\ZoneUpdateGrant;

/**
 * Refuses keys still referenced by a zone: dropping them would silently turn TSIG off for transfers.
 */
final class DeleteTsigKeyAction
{
    public function handle(TsigKey $key): void
    {
        $zones = Zone::query()->where('transfer_tsig_key_id', $key->id)->orWhere('tsig_key_id', $key->id)
            ->orWhereIn('id', ZoneUpdateGrant::query()->where('tsig_key_id', $key->id)->select('zone_id'))
            ->orderBy('name')->pluck('name');
        if ($zones->isNotEmpty()) {
            throw ValidationException::withMessages(['key' => __('Key in use by: :zones', ['zones' => $zones->implode(', ')])]);
        }

        $key->delete();
    }
}
