<?php

declare(strict_types=1);

namespace Modules\Zones\Actions;

use Illuminate\Database\UniqueConstraintViolationException;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Str;
use Illuminate\Validation\ValidationException;
use Modules\Core\Settings\GeneralSettings;
use Modules\Zones\Data\ZoneData;
use Modules\Zones\Enums\DnssecKeyRole;
use Modules\Zones\Enums\DnssecKeyState;
use Modules\Zones\Enums\RecordType;
use Modules\Zones\Enums\ZoneType;
use Modules\Zones\Models\TsigKey;
use Modules\Zones\Models\View;
use Modules\Zones\Models\Zone;
use Modules\Zones\Support\DomainName;
use Modules\Zones\Validators\DestinationValidator;

/**
 * Native zones are born with an apex NS; forward/stub/slave zones get default SOA values and their destinations
 * (docs/09; slave masters and TSIG key per docs/12 §4). Slave records live only on the nodes (AXFR from the masters).
 * docs/16: `master` is stored as native with `transfer_allow` (required), DNSSEC and clusters are set before the first
 * revision, so a new zone always has exactly one revision.
 */
final readonly class CreateZoneAction
{
    private const DEFAULT_PRIMARY_NS = 'localhost.';

    private const DEFAULT_ADMIN_EMAIL = 'hostmaster@localhost';

    public function __construct(
        private PublishZoneAction $publish,
        private DestinationValidator $destinations,
        private UpdateZoneTransferAction $transfer,
        private GenerateDnssecKeyAction $dnssecKeys,
    ) {}

    public function handle(ZoneData $data, ?string $actorId = null): Zone
    {
        $requiresTransfer = $data->type === ZoneType::Master;
        $type = $requiresTransfer ? ZoneType::Native : $data->type;
        $column = $type->destinationsColumn();

        if ($type !== ZoneType::Native && $column === null) {
            throw ValidationException::withMessages(['type' => __('Unsupported zone type.')]);
        }

        $name = DomainName::absolute($data->name);
        $errors = ['name' => $name === null ? __('Invalid zone name.') : null];
        $transferAllow = [];

        if ($column === null) {
            $primaryNs = DomainName::absolute((string) $data->soa_primary_ns);
            $adminEmail = (string) $data->soa_admin_email;
            $errors['soa_primary_ns'] = $primaryNs === null ? __('Invalid primary name server.') : null;
            $errors['soa_admin_email'] = filter_var($adminEmail, FILTER_VALIDATE_EMAIL) === false ? __('Invalid administrator e-mail.') : null;
            $destinations = [];
            $transferAllow = $this->transfer->cidrs($data->transfer_allow ?? [], $errors);
            if ($requiresTransfer && $transferAllow === []) {
                $errors['transfer_allow'] = __('A primary zone with transfer needs at least one authorized CIDR.');
            }
        } else {
            $primaryNs = self::DEFAULT_PRIMARY_NS;
            $adminEmail = self::DEFAULT_ADMIN_EMAIL;
            try {
                $destinations = $this->destinations->validate($type, $data->{$column}, $column);
            } catch (ValidationException $e) {
                $errors = [...$errors, ...array_map(fn (array $m): string => $m[0], $e->errors())];
                $destinations = [];
            }
        }

        $tsigKeyId = $this->tsigKey($data, $type, $errors);
        if ($data->dnssec && $type !== ZoneType::Native) {
            $errors['dnssec'] = __('Only native zones can be signed.');
        }

        try {
            $clusterIds = UpdateZoneClustersAction::validated($data->cluster_ids ?? [], null);
        } catch (ValidationException $e) {
            $errors = [...$errors, ...array_map(fn (array $m): string => $m[0], $e->errors())];
            $clusterIds = [];
        }

        $errors = array_filter($errors);
        // The view is fixed at creation: no update path moves a zone to another view.
        $view = (string) $data->view === '' ? View::default() : View::findByKey((string) $data->view);
        if ($view === null) {
            throw ValidationException::withMessages([...$errors, 'view' => __('Unknown view.')]);
        }

        if ($name !== null && Zone::query()->where('view_id', $view->id)->where('name', $name)->exists()) {
            $errors['name'] = __('This zone already exists.');
        }

        if ($errors !== []) {
            throw ValidationException::withMessages($errors);
        }

        $attributes = [
            'view_id' => $view->id,
            'name' => (string) $name,
            'type' => $type,
            'serial' => 0,
            'soa_primary_ns' => (string) $primaryNs,
            'soa_admin_email' => $adminEmail,
            ...($column === null ? [] : [$column => $destinations]),
            'tsig_key_id' => $type === ZoneType::Slave ? $tsigKeyId : null,
            ...($type === ZoneType::Native ? ['transfer_allow' => $transferAllow, 'transfer_tsig_key_id' => $tsigKeyId] : []),
            'in_catalog' => $data->in_catalog,
        ];

        try {
            return $this->create($attributes, $clusterIds, $data->dnssec, $actorId);
        } catch (UniqueConstraintViolationException) {
            // Lost a race with a concurrent create of the same zone.
            throw ValidationException::withMessages(['name' => __('This zone already exists.')]);
        }
    }

    /**
     * `tsig_key` (ULID or name) or the older `tsig_key_id`: slave = towards the masters, native = required for AXFR.
     *
     * @param  array<string, array<mixed>|string|null>  $errors
     */
    private function tsigKey(ZoneData $data, ZoneType $type, array &$errors): ?string
    {
        $key = trim((string) ($data->tsig_key ?? $data->tsig_key_id));
        if ($key === '' || ! in_array($type, [ZoneType::Slave, ZoneType::Native], true)) {
            return null;
        }

        $id = TsigKey::query()
            ->when(Str::isUlid($key), fn ($q) => $q->whereKey(strtolower($key)), fn ($q) => $q->where('name', rtrim(strtolower($key), '.').'.'))
            ->value('id');
        if ($id === null) {
            $errors[$data->tsig_key !== null ? 'tsig_key' : 'tsig_key_id'] = __('Unknown TSIG key.');
        }

        return $id === null ? null : (string) $id;
    }

    /**
     * @param  array<string, mixed>  $attributes
     * @param  list<string>  $clusterIds
     */
    private function create(array $attributes, array $clusterIds, bool $dnssec, ?string $actorId): Zone
    {
        return DB::transaction(function () use ($attributes, $clusterIds, $dnssec, $actorId): Zone {
            $zone = Zone::query()->create($attributes);

            if ($zone->type === ZoneType::Native) {
                // The zone is born resolvable: apex NS pointing at the SOA primary.
                $zone->records()->create([
                    'name' => $zone->name,
                    'type' => RecordType::NS,
                    'content' => $zone->soa_primary_ns,
                    'ttl' => app(GeneralSettings::class)->default_ttl,
                ]);
            }

            DB::table('zone_clusters')->insert(array_map(fn (string $id): array => ['zone_id' => $zone->id, 'cluster_id' => $id], $clusterIds));

            if ($dnssec) {
                $this->dnssecKeys->handle($zone, DnssecKeyRole::Ksk, DnssecKeyState::Active);
                $this->dnssecKeys->handle($zone, DnssecKeyRole::Zsk, DnssecKeyState::Active);
                $zone->fill(['dnssec_enabled' => true])->save();
            }

            $this->publish->handle($zone, $actorId);

            return $zone->refresh();
        });
    }
}
