<?php

declare(strict_types=1);

namespace Modules\Zones\Support;

use App\Models\User;
use Illuminate\Support\Facades\Gate;
use Modules\Zones\Actions\DeleteZoneAction;
use Modules\Zones\Contracts\ZoneDeletion;
use Modules\Zones\Models\Zone;

final readonly class EloquentZoneDeletion implements ZoneDeletion
{
    public function __construct(private DeleteZoneAction $delete) {}

    public function delete(string $zoneId, User $actor): void
    {
        $zone = Zone::query()->findOrFail($zoneId);
        Gate::forUser($actor)->authorize('delete', $zone);
        $this->delete->handle($zone, $actor->getKey());
    }

    public function name(string $zoneId): ?string
    {
        return Zone::query()->whereKey($zoneId)->value('name');
    }
}
