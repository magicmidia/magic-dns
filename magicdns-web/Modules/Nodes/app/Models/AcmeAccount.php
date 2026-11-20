<?php

declare(strict_types=1);

namespace Modules\Nodes\Models;

use Illuminate\Database\Eloquent\Attributes\Fillable;
use Illuminate\Database\Eloquent\Attributes\Hidden;
use Illuminate\Database\Eloquent\Concerns\HasUlids;
use Illuminate\Database\Eloquent\Model;

/**
 * ES256 ACME account per directory URL. `kid` is the account URL (null until registered).
 *
 * @property string $directory_url
 * @property string|null $kid
 * @property string $private_key PKCS#8 PEM (encrypted cast)
 */
#[Fillable(['directory_url', 'kid', 'private_key'])]
#[Hidden(['private_key'])]
class AcmeAccount extends Model
{
    use HasUlids;

    /**
     * @return array<string, string>
     */
    protected function casts(): array
    {
        return ['private_key' => 'encrypted'];
    }
}
