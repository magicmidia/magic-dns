<?php

declare(strict_types=1);

namespace App\Models;

use Illuminate\Database\Eloquent\Concerns\HasUlids;
use Laravel\Passkeys\Passkey as BasePasskey;

/**
 * Security key (WebAuthn second factor, docs/16 C28) with a ULID key like every other table.
 */
class Passkey extends BasePasskey
{
    use HasUlids;
}
