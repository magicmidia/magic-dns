<?php

declare(strict_types=1);

namespace Modules\Nodes\Models;

use Illuminate\Database\Eloquent\Attributes\Fillable;
use Illuminate\Database\Eloquent\Concerns\HasUlids;
use Illuminate\Database\Eloquent\Model;

/**
 * @property string $id
 * @property string $certificate_pem
 * @property string $private_key_encrypted PEM, encrypted at rest with APP_KEY
 * @property int $next_serial
 */
#[Fillable(['certificate_pem', 'private_key_encrypted', 'next_serial'])]
class CertificateAuthority extends Model
{
    use HasUlids;

    /**
     * @return array<string, string>
     */
    protected function casts(): array
    {
        return [
            'private_key_encrypted' => 'encrypted',
            'next_serial' => 'integer',
        ];
    }
}
