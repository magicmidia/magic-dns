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
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Str;
use Modules\Core\Enums\Permission;
use Modules\Core\Support\TeamAccess;
use Modules\Zones\Enums\DnssecAlgorithm;
use Modules\Zones\Enums\DnssecDenial;
use Modules\Zones\Enums\DnssecKeyRole;
use Modules\Zones\Enums\DnssecKeyState;
use Modules\Zones\Enums\ZoneType;
use Modules\Zones\Policies\ZonePolicy;
use Modules\Zones\Settings\DnssecSettings;
use Modules\Zones\Settings\TransferSettings;
use Modules\Zones\Settings\ZoneDefaultsSettings;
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
 * @property bool $in_catalog member of the RFC 9432 catalog when eligible (docs/16 C7)
 * @property string|null $record_template_id template applied at creation (docs/16 C26)
 * @property string $publish_mode auto | manual (docs/16 C34)
 * @property bool $critical changes need a second user's approval (docs/16 C34)
 * @property string $visibility external | internal (docs/16 C34)
 * @property string $dnssec_key_model ksk_zsk | csk (docs/16 C35)
 * @property bool $dnssec_nsec3_optout
 * @property int $dnssec_nsec3_iterations
 * @property int $dnssec_signature_validity_days
 * @property int $dnssec_resign_before_days
 * @property int $dnssec_dnskey_ttl
 * @property bool $dnssec_publish_cds
 * @property string $dnssec_key_storage database | pkcs11 | offline
 * @property Carbon|null $ds_submitted_at
 */
#[Fillable([
    'view_id', 'name', 'type', 'serial', 'soa_primary_ns', 'soa_admin_email',
    'soa_refresh', 'soa_retry', 'soa_expire', 'soa_minimum', 'forwarders', 'masters',
    'dnssec_enabled', 'dnssec_algorithm', 'dnssec_denial', 'transfer_allow', 'also_notify', 'transfer_tsig_key_id', 'tsig_key_id', 'in_catalog',
    'record_template_id', 'publish_mode', 'critical', 'visibility', 'dnssec_key_model', 'dnssec_nsec3_optout',
    'dnssec_nsec3_iterations', 'dnssec_signature_validity_days', 'dnssec_resign_before_days', 'dnssec_dnskey_ttl',
    'dnssec_publish_cds', 'dnssec_key_storage', 'ds_submitted_at',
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
        $now ??= now();

        // docs/16 C34: format of ZoneDefaultsSettings; always strictly greater, so switching formats never goes back.
        return match (app(ZoneDefaultsSettings::class)->serial_format) {
            'epoch' => max($this->serial + 1, $now->getTimestamp()),
            'increment' => $this->serial + 1,
            default => max($this->serial + 1, (int) $now->format('Ymd') * 100),
        };
    }

    /**
     * docs/16 C34: `reverse` (*.arpa), `internal` (a view other than default, or visibility internal) or `external`.
     */
    public function zoneClass(): string
    {
        return match (true) {
            str_ends_with($this->name, '.arpa.') => 'reverse',
            $this->visibility === 'internal' || $this->view->name !== View::DEFAULT => 'internal',
            default => 'external',
        };
    }

    /**
     * Manual publication (docs/16 C34): record edits stay in the zone until "Publicar"; critical zones always.
     */
    public function publishesManually(): bool
    {
        return $this->publish_mode === 'manual' || $this->critical;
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
     * DS of each active or DS-only KSK, for the registrar; [] when unsigned. Two entries during a KSK rollover. Digest type from
     * DnssecSettings::ds_digest (2 = SHA-256, 4 = SHA-384, docs/16 C35) unless given.
     *
     * @return list<string>
     */
    public function dsRecords(?int $digestType = null): array
    {
        if (! $this->dnssec_enabled) {
            return [];
        }
        $digestType ??= app(DnssecSettings::class)->ds_digest;

        return $this->dnssecKeys()->where('role', DnssecKeyRole::Ksk)->whereIn('state', [DnssecKeyState::Active, DnssecKeyState::DsOnly])
            ->orderBy('created_at')->orderBy('id')->get()
            ->map(fn (DnssecKey $k): string => Dnssec::dsRecord($this->name, $k->algorithm, (string) base64_decode($k->public_key, true), $digestType))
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
     * Clusters the zone is restricted to (docs/16 C2); [] = every cluster.
     *
     * @return list<string>
     */
    public function clusterIds(): array
    {
        return DB::table('zone_clusters')->where('zone_id', $this->id)->orderBy('cluster_id')->pluck('cluster_id')->map(strval(...))->all();
    }

    /**
     * Native zone answering AXFR to someone (docs/16 C1: what `type = master` asks for), by its own ACL or the default.
     */
    public function transferEnabled(): bool
    {
        return $this->type === ZoneType::Native && $this->effectiveTransfer()['allow'] !== [];
    }

    /**
     * Transfer ACL and TSIG key the nodes apply (docs/16 C31): each the zone's own, else the TransferSettings default.
     *
     * @return array{allow: list<string>, tsig_key_id: string|null, inherited_allow: bool}
     */
    public function effectiveTransfer(): array
    {
        $defaults = app(TransferSettings::class);
        $inherited = $this->transfer_allow === [];

        return [
            'allow' => $inherited ? $defaults->default_allow : $this->transfer_allow,
            'tsig_key_id' => $this->transfer_tsig_key_id ?? $defaults->default_tsig_key_id,
            'inherited_allow' => $inherited,
        ];
    }

    /**
     * @return HasMany<ZoneUpdateGrant, $this>
     */
    public function updateGrants(): HasMany
    {
        return $this->hasMany(ZoneUpdateGrant::class);
    }

    /**
     * @return HasMany<ZoneChangeRequest, $this>
     */
    public function changeRequests(): HasMany
    {
        return $this->hasMany(ZoneChangeRequest::class);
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

    /**
     * Zones of the ordinary lists: the catalog (docs/16 C7) is compiled, not listed.
     *
     * @param  Builder<self>  $query
     */
    #[Scope]
    protected function listed(Builder $query): void
    {
        $query->where('zones.type', '!=', ZoneType::Catalog);
    }

    /**
     * Type filter (docs/16 C1): `master` = native zones with transfer on; `native` = every native zone.
     *
     * @param  Builder<self>  $query
     */
    #[Scope]
    protected function ofType(Builder $query, string $type): void
    {
        $types = array_map('trim', explode(',', strtolower($type)));
        $query->where(function (Builder $q) use ($types): void {
            foreach ($types as $type) {
                $type === ZoneType::Master->value
                    ? $q->orWhere(fn (Builder $q) => $q->where('zones.type', ZoneType::Native)
                        ->when(app(TransferSettings::class)->default_allow === [], fn (Builder $q) => $q->whereJsonLength('zones.transfer_allow', '>', 0)))
                    : $q->orWhere('zones.type', $type);
            }
        });
    }

    /**
     * Zone class filter (docs/16 C34), same rule as zoneClass(): reverse (`*.arpa.`), internal (visibility or a
     * non-default view), external.
     *
     * @param  Builder<self>  $query
     */
    #[Scope]
    protected function ofClass(Builder $query, string $class): void
    {
        if ($class === 'reverse') {
            $query->where('zones.name', 'like', '%.arpa.');

            return;
        }
        $defaultView = View::query()->where('name', View::DEFAULT)->value('id');
        $query->where('zones.name', 'not like', '%.arpa.')->where(fn (Builder $q) => $class === 'internal'
            ? $q->where('zones.visibility', 'internal')->orWhere('zones.view_id', '!=', $defaultView)
            : $q->where('zones.visibility', '!=', 'internal')->where('zones.view_id', $defaultView));
    }

    /**
     * Listed zones visible to $user per class (tabs of the zone list).
     *
     * @return array{external: int, internal: int, reverse: int}
     */
    public static function classCounts(User $user): array
    {
        $count = fn (string $class): int => self::query()->visibleTo($user)->listed()->ofClass($class)->count();

        return ['external' => $count('external'), 'internal' => $count('internal'), 'reverse' => $count('reverse')];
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
            'in_catalog' => 'boolean',
            'critical' => 'boolean',
            'dnssec_nsec3_optout' => 'boolean',
            'dnssec_nsec3_iterations' => 'integer',
            'dnssec_signature_validity_days' => 'integer',
            'dnssec_resign_before_days' => 'integer',
            'dnssec_dnskey_ttl' => 'integer',
            'dnssec_publish_cds' => 'boolean',
            'ds_submitted_at' => 'datetime',
            'transfer_allow' => 'array',
            'also_notify' => 'array',
            'forwarders' => 'array',
            'masters' => 'array',
            'metadata' => 'array',
        ];
    }
}
