<?php

declare(strict_types=1);

namespace Modules\Zones\Models;

use Illuminate\Database\Eloquent\Attributes\Fillable;
use Illuminate\Database\Eloquent\Concerns\HasUlids;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Eloquent\Relations\BelongsTo;

/**
 * RFC 2136 grant (docs/16 C3): `tsig_key_id` may UPDATE `types` ([] = A, AAAA, CNAME, PTR, TXT, SRV) at names equal
 * to or below `name_suffix` (null = the whole zone).
 *
 * @property string $id
 * @property string $zone_id
 * @property string $tsig_key_id
 * @property list<string>|null $types
 * @property string|null $name_suffix
 */
#[Fillable(['zone_id', 'tsig_key_id', 'types', 'name_suffix'])]
class ZoneUpdateGrant extends Model
{
    use HasUlids;

    /** Types a grant without `types` allows (sync.proto UpdateGrant). */
    public const array DEFAULT_TYPES = ['A', 'AAAA', 'CNAME', 'PTR', 'TXT', 'SRV'];

    /**
     * @return BelongsTo<TsigKey, $this>
     */
    public function tsigKey(): BelongsTo
    {
        return $this->belongsTo(TsigKey::class);
    }

    /**
     * @return list<string>
     */
    public function allowedTypes(): array
    {
        return $this->types === null || $this->types === [] ? self::DEFAULT_TYPES : $this->types;
    }

    /**
     * $fqdn is the suffix itself or below it.
     */
    public function coversName(string $fqdn): bool
    {
        $suffix = (string) $this->name_suffix;

        return $suffix === '' || $fqdn === $suffix || str_ends_with($fqdn, '.'.$suffix);
    }

    /**
     * @return array<string, string>
     */
    protected function casts(): array
    {
        return ['types' => 'array'];
    }
}
