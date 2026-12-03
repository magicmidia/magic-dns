<?php

declare(strict_types=1);

namespace Modules\Nodes\Models;

use Illuminate\Database\Eloquent\Attributes\Fillable;
use Illuminate\Database\Eloquent\Attributes\Hidden;
use Illuminate\Database\Eloquent\Concerns\HasUlids;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Eloquent\Relations\BelongsTo;
use Illuminate\Support\Carbon;
use Modules\Nodes\Enums\TlsCertificateSource;
use Modules\Nodes\Enums\TlsCertificateStatus;
use Spatie\Activitylog\Models\Concerns\LogsActivity;
use Spatie\Activitylog\Support\LogOptions;

/**
 * DoT/DoH/DoQ certificate served by the nodes of a cluster (or all, `cluster_id` null) via the gateway (docs/12 §5).
 *
 * @property string $id
 * @property string $name
 * @property list<string> $domains
 * @property TlsCertificateSource $source
 * @property string|null $cluster_id
 * @property string|null $cert_pem full chain, leaf first
 * @property string|null $private_key KEK envelope (AAD `tls:<id>`) of the PKCS#8 PEM
 * @property Carbon|null $not_after
 * @property TlsCertificateStatus $status
 * @property string|null $last_error
 * @property list<string> $usage dot | doh | doq | xot (docs/16 C36, informative)
 */
#[Fillable(['id', 'name', 'domains', 'source', 'cluster_id', 'cert_pem', 'private_key', 'not_after', 'status', 'last_error', 'usage'])]
#[Hidden(['private_key'])]
class TlsCertificate extends Model
{
    use HasUlids, LogsActivity;

    /**
     * @return BelongsTo<Cluster, $this>
     */
    public function cluster(): BelongsTo
    {
        return $this->belongsTo(Cluster::class);
    }

    public function getActivitylogOptions(): LogOptions
    {
        return LogOptions::defaults()->logOnly(['name', 'domains', 'source', 'cluster_id', 'not_after', 'status'])->logOnlyDirty()->dontLogEmptyChanges();
    }

    /**
     * @return array<string, string>
     */
    protected function casts(): array
    {
        return [
            'domains' => 'array',
            'usage' => 'array',
            'source' => TlsCertificateSource::class,
            'status' => TlsCertificateStatus::class,
            'not_after' => 'datetime',
        ];
    }
}
