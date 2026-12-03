<?php

declare(strict_types=1);

namespace Modules\Telemetry\Models;

use Illuminate\Database\Eloquent\Attributes\Fillable;
use Illuminate\Database\Eloquent\Concerns\HasUlids;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Support\Carbon;
use Spatie\Activitylog\Models\Concerns\LogsActivity;
use Spatie\Activitylog\Support\LogOptions;

/**
 * Outgoing webhook (docs/16 C30): POST per selected event, signed with `X-MagicDNS-Signature`.
 *
 * @property string $id
 * @property string $url
 * @property string $format json | chat
 * @property string|null $secret
 * @property int $retries
 * @property int $timeout seconds
 * @property list<string> $events
 * @property bool $active
 * @property int|null $last_status 0 = transport error
 * @property Carbon|null $last_delivery_at
 */
#[Fillable(['url', 'format', 'secret', 'retries', 'timeout', 'events', 'active', 'last_status', 'last_delivery_at'])]
class Webhook extends Model
{
    use HasUlids, LogsActivity;

    public const array EVENTS = ['zone_changed', 'record_changed', 'replication_failed', 'node_down', 'expiring', 'suspicious_login'];

    public const array FORMATS = ['json', 'chat'];

    protected $hidden = ['secret'];

    public function getActivitylogOptions(): LogOptions
    {
        return LogOptions::defaults()->logOnly(['url', 'format', 'retries', 'timeout', 'events', 'active'])->logOnlyDirty()->dontLogEmptyChanges();
    }

    protected function casts(): array
    {
        return ['secret' => 'encrypted', 'retries' => 'integer', 'timeout' => 'integer', 'events' => 'array', 'active' => 'boolean',
            'last_status' => 'integer', 'last_delivery_at' => 'datetime'];
    }
}
