<?php

declare(strict_types=1);

namespace Modules\Core\Models;

use Illuminate\Database\Eloquent\Concerns\HasUlids;
use Laravel\Sanctum\PersonalAccessToken as SanctumPersonalAccessToken;

/**
 * personal_access_tokens has a ULID primary key; registered in CoreServiceProvider.
 */
class PersonalAccessToken extends SanctumPersonalAccessToken
{
    use HasUlids;
}
