<?php

declare(strict_types=1);

namespace Modules\Core\Models;

use Illuminate\Database\Eloquent\Concerns\HasUlids;
use Laravel\Sanctum\PersonalAccessToken as SanctumPersonalAccessToken;

/**
 * personal_access_tokens has a ULID primary key; registered in CoreServiceProvider.
 *
 * @property list<string>|null $zone_ids null = every zone the owner may access (docs/16 C28)
 */
class PersonalAccessToken extends SanctumPersonalAccessToken
{
    use HasUlids;

    /**
     * @return array<string, string>
     */
    protected function casts(): array
    {
        return ['zone_ids' => 'array']; // merged with Sanctum's $casts
    }
}
