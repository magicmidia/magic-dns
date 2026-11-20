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
use Modules\Zones\Models\View;
use Modules\Zones\Models\Zone;
use Modules\Zones\Support\DomainName;

final readonly class CreateZoneAction
{
    public function __construct(private PublishZoneAction $publish) {}

    public function handle(ZoneData $data, ?string $actorId = null): Zone
    {
        $name = DomainName::absolute($data->name);
        $primaryNs = DomainName::absolute($data->soa_primary_ns);
        $email = filter_var($data->soa_admin_email, FILTER_VALIDATE_EMAIL);

        $errors = array_filter([
            'name' => $name === null ? __('Invalid zone name.') : null,
            'soa_primary_ns' => $primaryNs === null ? __('Invalid primary name server.') : null,
            'soa_admin_email' => $email === false ? __('Invalid administrator e-mail.') : null,
        ]);

        $view = View::default();

        if ($name !== null && Zone::query()->where('view_id', $view->id)->where('name', $name)->exists()) {
            $errors['name'] = __('This zone already exists.');
        }

        if ($errors !== []) {
            throw ValidationException::withMessages($errors);
        }

        try {
            return $this->create($view, (string) $name, (string) $primaryNs, $data, $actorId);
        } catch (UniqueConstraintViolationException) {
            // Lost a race with a concurrent create of the same zone.
            throw ValidationException::withMessages(['name' => __('This zone already exists.')]);
        }
    }

    private function create(View $view, string $name, string $primaryNs, ZoneData $data, ?string $actorId): Zone
    {
        return DB::transaction(function () use ($view, $name, $primaryNs, $data, $actorId): Zone {
            $zone = Zone::query()->create([
                'view_id' => $view->id,
                'name' => $name,
                'type' => ZoneType::Native,
                'serial' => 0,
                'soa_primary_ns' => $primaryNs,
                'soa_admin_email' => $data->soa_admin_email,
            ]);

            // The zone is born resolvable: apex NS pointing at the SOA primary.
            $zone->records()->create([
                'name' => $name,
                'type' => RecordType::NS,
                'content' => $primaryNs,
                'ttl' => app(GeneralSettings::class)->default_ttl,
            ]);

            $this->publish->handle($zone, $actorId);

            return $zone->refresh();
        });
    }
}
