<?php

declare(strict_types=1);

namespace Modules\Core\Actions;

use Illuminate\Support\Facades\DB;
use Illuminate\Validation\ValidationException;
use Modules\Core\Data\TeamData;
use Modules\Core\Enums\ScopeType;
use Modules\Core\Models\Team;
use Modules\Core\Models\TeamScope;

/**
 * Creates or updates a team with its members and scopes; membership and scope changes are audited.
 */
final class SaveTeamAction
{
    public function handle(TeamData $data, ?Team $team = null): Team
    {
        $scopes = collect($data->scopes)
            ->map(fn (array $scope): string => $scope['type'].':'.strtolower($scope['id']))
            ->unique()->sort()->values();

        foreach (ScopeType::cases() as $type) {
            $ids = $scopes->filter(fn (string $s): bool => str_starts_with($s, $type->value.':'))
                ->map(fn (string $s): string => substr($s, strlen($type->value) + 1));
            if ($ids->isNotEmpty() && DB::table($type->table())->whereIn('id', $ids)->count() !== $ids->count()) {
                throw ValidationException::withMessages(['scopes' => __('Unknown cluster or zone in the scopes.')]);
            }
        }

        return DB::transaction(function () use ($data, $team, $scopes): Team {
            $team ??= new Team;
            $team->fill(['name' => trim($data->name), 'description' => $data->description])->save();

            $roles = collect($data->members)->mapWithKeys(fn (array $m): array => [strtolower($m['user_id']) => $m['role']]);
            $changes = $team->users()->sync($roles->map(fn (string $role): array => ['role' => $role])->all());
            if ($changes['attached'] !== [] || $changes['detached'] !== [] || $changes['updated'] !== []) {
                activity()->performedOn($team)->withProperties([...$changes, 'roles' => $roles->all()])->log('team members changed');
            }

            $before = $team->teamScopes()->get()
                ->map(fn (TeamScope $s): string => $s->scope_type->value.':'.$s->scope_id)->sort()->values();
            if ($before->all() !== $scopes->all()) {
                $team->teamScopes()->delete();
                $team->teamScopes()->createMany($scopes->map(function (string $s): array {
                    [$type, $id] = explode(':', $s, 2);

                    return ['scope_type' => $type, 'scope_id' => $id];
                })->all());
                activity()->performedOn($team)->withProperties(['old' => $before->all(), 'new' => $scopes->all()])->log('team scopes changed');
            }

            return $team;
        });
    }
}
