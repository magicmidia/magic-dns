<?php

declare(strict_types=1);

namespace Modules\Zones\Models;

use App\Models\User;
use Illuminate\Database\Eloquent\Attributes\Fillable;
use Illuminate\Database\Eloquent\Attributes\Scope;
use Illuminate\Database\Eloquent\Attributes\UsePolicy;
use Illuminate\Database\Eloquent\Builder;
use Illuminate\Database\Eloquent\Concerns\HasUlids;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Eloquent\Relations\BelongsTo;
use Illuminate\Database\Eloquent\Relations\HasMany;
use Illuminate\Support\Carbon;
use Illuminate\Support\Str;
use Modules\Core\Enums\Permission;
use Modules\Core\Support\TeamAccess;
use Modules\Zones\Enums\DnssecAlgorithm;
use Modules\Zones\Enums\DnssecDenial;
use Modules\Zones\Enums\DnssecKeyRole;
use Modules\Zones\Enums\DnssecKeyState;
use Modules\Zones\Enums\ZoneType;
use Modules\Zones\Policies\ZonePolicy;
use Modules\Zones\Support\Dnssec;
use Spatie\Activitylog\Models\Concerns\LogsActivity;
use Spatie\Activitylog\Support\LogOptions;

/**
 * @property string $id
 * @property string $name FQDN, lowercase, trailing dot
 * @property int $serial
 * @property ZoneType $type
 * @property bool $dnssec_enabled
 * @property DnssecAlgorithm $dnssec_algorithm
 * @property DnssecDenial $dnssec_denial
 * @property list<string> $transfer_allow CIDRs allowed to AXFR (native zones)
 * @property list<string> $also_notify IP[:port] (native zones)
 * @property string|null $transfer_tsig_key_id native zones: TSIG required for AXFR/NOTIFY
 * @property string|null $tsig_key_id slave zones: TSIG towards the masters
 */
#[Fillable([
    'view_id', 'name', 'type', 'serial', 'soa_primary_ns', 'soa_admin_email',
    'soa_refresh', 'soa_retry', 'soa_expire', 'soa_minimum', 'forwarders', 'masters',
    'dnssec_enabled', 'dnssec_algorithm', 'dnssec_denial', 'transfer_allow', 'also_notify', 'transfer_tsig_key_id', 'tsig_key_id',
])]
#[UsePolicy(ZonePolicy::class)]
class Zone extends Model
{
    use HasUlids, LogsActivity;

    /**
     * Next SOA serial in YYYYMMDDnn form, always strictly greater than the current one.
     */
    public function nextSerial(?Carbon $now = null): int
    {
        $base = (int) ($now ?? now())->format('Ymd') * 100;

        return max($this->serial + 1, $base);
    }

    /**
     * `{zone}` accepts the ULID or the FQDN (trailing dot optional, case-insensitive) in the default view (docs/08).
     *
     * @param  mixed  $value
     * @param  string|null  $field
     */
    public function resolveRouteBinding($value, $field = null): ?Model
    {
        if ($field !== null) {
            return parent::resolveRouteBinding($value, $field);
        }

        $value = (string) $value;

        return (Str::isUlid($value) ? self::query()->find(strtolower($value)) : null)
            ?? self::query()
                ->whereRelation('view', 'name', View::DEFAULT)
                ->where('name', rtrim(strtolower($value), '.').'.')
                ->first();
    }

    /**
     * Forwarders of a forward zone or masters of a stub zone; [] for zones with their own records.
     *
     * @return list<string>
     */
    public function destinations(): array
    {
        $column = $this->type->destinationsColumn();

        return $column === null ? [] : array_values((array) ($this->getAttribute($column) ?? []));
    }

    /**
     * @return BelongsTo<View, $this>
     */
    public function view(): BelongsTo
    {
        return $this->belongsTo(View::class);
    }

    /**
     * @return HasMany<Record, $this>
     */
    public function records(): HasMany
    {
        return $this->hasMany(Record::class);
    }

    /**
     * @return HasMany<DnssecKey, $this>
     */
    public function dnssecKeys(): HasMany
    {
        return $this->hasMany(DnssecKey::class);
    }

    /**
     * Keys still in the zone (`published` + `active`), oldest first.
     *
     * @return HasMany<DnssecKey, $this>
     */
    public function liveDnssecKeys(): HasMany
    {
        return $this->dnssecKeys()->whereIn('state', [DnssecKeyState::Published, DnssecKeyState::Active])->orderBy('created_at')->orderBy('id');
    }

    /**
     * DS (SHA-256) of each active KSK, for the registrar; [] when unsigned. Two entries during a KSK rollover.
     *
     * @return list<string>
     */
    public function dsRecords(): array
    {
        if (! $this->dnssec_enabled) {
            return [];
        }

        return $this->liveDnssecKeys()->where('role', DnssecKeyRole::Ksk)->where('state', DnssecKeyState::Active)->get()
            ->map(fn (DnssecKey $k): string => Dnssec::dsRecord($this->name, $k->algorithm, (string) base64_decode($k->public_key, true)))
            ->values()->all();
    }

    /**
     * Native zones: TSIG for AXFR and NOTIFY; slave zones: TSIG towards the masters (docs/12 §4).
     *
     * @return BelongsTo<TsigKey, $this>
     */
    public function transferKey(): BelongsTo
    {
        return $this->belongsTo(TsigKey::class, $this->type === ZoneType::Slave ? 'tsig_key_id' : 'transfer_tsig_key_id');
    }

    /**
     * @return HasMany<ZoneRevision, $this>
     */
    public function revisions(): HasMany
    {
        return $this->hasMany(ZoneRevision::class);
    }

    /**
     * Zones the user may access with $permission: all with a global role, else those of their team scopes.
     *
     * @param  Builder<self>  $query
     */
    #[Scope]
    protected function visibleTo(Builder $query, User $user, Permission $permission = Permission::ZonesView): void
    {
        TeamAccess::constrainZones($query, $user, $permission, 'zones.id');
    }

    public function getActivitylogOptions(): LogOptions
    {
        return LogOptions::defaults()->logFillable()->logOnlyDirty()->dontLogEmptyChanges();
    }

    /**
     * @return array<string, string>
     */
    protected function casts(): array
    {
        return [
            'type' => ZoneType::class,
            'serial' => 'integer',
            'dnssec_enabled' => 'boolean',
            'dnssec_algorithm' => DnssecAlgorithm::class,
            'dnssec_denial' => DnssecDenial::class,
            'transfer_allow' => 'array',
            'also_notify' => 'array',
            'forwarders' => 'array',
            'masters' => 'array',
            'metadata' => 'array',
        ];
    }
}
