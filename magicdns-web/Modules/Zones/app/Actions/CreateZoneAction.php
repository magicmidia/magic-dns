<?php

declare(strict_types=1);

namespace Modules\Zones\Actions;

use Illuminate\Database\UniqueConstraintViolationException;
use Illuminate\Support\Facades\DB;
use Illuminate\Validation\ValidationException;
use Modules\Core\Settings\GeneralSettings;
use Modules\Zones\Data\ZoneData;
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
 */
final readonly class CreateZoneAction
{
    private const DEFAULT_PRIMARY_NS = 'localhost.';

    private const DEFAULT_ADMIN_EMAIL = 'hostmaster@localhost';

    public function __construct(
        private PublishZoneAction $publish,
        private DestinationValidator $destinations,
    ) {}

    public function handle(ZoneData $data, ?string $actorId = null): Zone
    {
        $column = $data->type->destinationsColumn();

        if ($data->type !== ZoneType::Native && $column === null) {
            throw ValidationException::withMessages(['type' => __('Unsupported zone type.')]);
        }

        $name = DomainName::absolute($data->name);
        $errors = ['name' => $name === null ? __('Invalid zone name.') : null];

        if ($column === null) {
            $primaryNs = DomainName::absolute((string) $data->soa_primary_ns);
            $adminEmail = (string) $data->soa_admin_email;
            $errors['soa_primary_ns'] = $primaryNs === null ? __('Invalid primary name server.') : null;
            $errors['soa_admin_email'] = filter_var($adminEmail, FILTER_VALIDATE_EMAIL) === false ? __('Invalid administrator e-mail.') : null;
            $destinations = [];
        } else {
            $primaryNs = self::DEFAULT_PRIMARY_NS;
            $adminEmail = self::DEFAULT_ADMIN_EMAIL;
            try {
                $destinations = $this->destinations->validate($data->type, $data->{$column}, $column);
            } catch (ValidationException $e) {
                $errors = [...$errors, ...array_map(fn (array $m): string => $m[0], $e->errors())];
                $destinations = [];
            }
        }

        $tsigKeyId = $data->type === ZoneType::Slave && (string) $data->tsig_key_id !== '' ? strtolower((string) $data->tsig_key_id) : null;
        if ($tsigKeyId !== null && ! TsigKey::query()->whereKey($tsigKeyId)->exists()) {
            $errors['tsig_key_id'] = __('Unknown TSIG key.');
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
            'type' => $data->type,
            'serial' => 0,
            'soa_primary_ns' => (string) $primaryNs,
            'soa_admin_email' => $adminEmail,
            ...($column === null ? [] : [$column => $destinations]),
            'tsig_key_id' => $tsigKeyId,
        ];

        try {
            return $this->create($attributes, $actorId);
        } catch (UniqueConstraintViolationException) {
            // Lost a race with a concurrent create of the same zone.
            throw ValidationException::withMessages(['name' => __('This zone already exists.')]);
        }
    }

    /**
     * @param  array<string, mixed>  $attributes
     */
    private function create(array $attributes, ?string $actorId): Zone
    {
        return DB::transaction(function () use ($attributes, $actorId): Zone {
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

            $this->publish->handle($zone, $actorId);

            return $zone->refresh();
        });
    }
}
