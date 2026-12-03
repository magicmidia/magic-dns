<?php

declare(strict_types=1);

namespace Modules\Zones\Models;

use Illuminate\Database\Eloquent\Attributes\Fillable;
use Illuminate\Database\Eloquent\Attributes\Hidden;
use Illuminate\Database\Eloquent\Concerns\HasUlids;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Eloquent\Relations\BelongsTo;
use Illuminate\Support\Carbon;
use Modules\Zones\Enums\DnssecAlgorithm;
use Modules\Zones\Enums\DnssecKeyRole;
use Modules\Zones\Enums\DnssecKeyState;

/**
 * DNSSEC key (docs/12 §2.1). `public_key` is raw base64 (P-256 x‖y, Ed25519 32 bytes); `private_key` is the
 * KEK envelope (AAD `dnssec:<id>`) of PKCS#8 DER (P-256) or the 32-byte seed (Ed25519).
 *
 * @property string $id
 * @property string $zone_id
 * @property DnssecKeyRole $role
 * @property DnssecAlgorithm $algorithm
 * @property int $key_tag
 * @property string $public_key
 * @property string $private_key
 * @property DnssecKeyState $state
 * @property Carbon|null $published_at
 * @property Carbon|null $activated_at
 * @property Carbon|null $inactive_at
 * @property Carbon|null $retired_at
 * @property string $storage database | pkcs11 (private_key = CKA_LABEL) | offline (docs/16 C35)
 */
#[Fillable([
    'id', 'zone_id', 'role', 'algorithm', 'key_tag', 'public_key', 'private_key', 'state',
    'published_at', 'activated_at', 'inactive_at', 'retired_at', 'storage',
])]
#[Hidden(['private_key'])]
class DnssecKey extends Model
{
    use HasUlids;

    /**
     * @return BelongsTo<Zone, $this>
     */
    public function zone(): BelongsTo
    {
        return $this->belongsTo(Zone::class);
    }

    /**
     * @return array<string, string>
     */
    protected function casts(): array
    {
        return [
            'role' => DnssecKeyRole::class,
            'algorithm' => DnssecAlgorithm::class,
            'state' => DnssecKeyState::class,
            'key_tag' => 'integer',
            'published_at' => 'datetime',
            'activated_at' => 'datetime',
            'inactive_at' => 'datetime',
            'retired_at' => 'datetime',
        ];
    }
}
