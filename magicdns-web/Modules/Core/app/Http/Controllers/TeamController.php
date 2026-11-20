<?php

declare(strict_types=1);

namespace Modules\Core\Http\Controllers;

use App\Models\User;
use Illuminate\Http\RedirectResponse;
use Illuminate\Support\Facades\DB;
use Inertia\Inertia;
use Inertia\Response;
use Modules\Core\Actions\SaveTeamAction;
use Modules\Core\Data\TeamData;
use Modules\Core\Enums\Role;
use Modules\Core\Models\Team;
use Modules\Core\Models\TeamScope;

/**
 * Settings → Teams (docs/06, Onda 8); `users.manage`.
 */
final class TeamController
{
    public function index(): Response
    {
        // shortcut: reads Nodes'/Zones' tables directly for the scope picker (no read contracts yet); whole lists in one prop.
        $clusters = DB::table('clusters')->orderBy('name')->get(['id', 'name']);
        $zones = DB::table('zones')->orderBy('name')->get(['id', 'name']);
        $names = ['cluster' => $clusters->pluck('name', 'id'), 'zone' => $zones->pluck('name', 'id')];

        return Inertia::render('Core::Teams', [
            'teams' => Team::query()->with(['users:id,name', 'teamScopes'])->orderBy('name')->get()->map(fn (Team $team): array => [
                'id' => $team->id,
                'name' => $team->name,
                'description' => $team->description,
                'members' => $team->users->map(fn (User $u): array => [
                    'user_id' => $u->id,
                    'name' => $u->name,
                    'role' => $u->getRelationValue('pivot')?->getAttribute('role'),
                ])->values(),
                // Scopes of deleted clusters/zones match nothing and are dropped here.
                'scopes' => $team->teamScopes
                    ->filter(fn (TeamScope $s): bool => $names[$s->scope_type->value]->has($s->scope_id))
                    ->map(fn (TeamScope $s): array => [
                        'type' => $s->scope_type->value,
                        'id' => $s->scope_id,
                        'name' => $names[$s->scope_type->value][$s->scope_id],
                    ])->values(),
            ]),
            'users' => User::query()->orderBy('name')->get(['id', 'name', 'email']),
            'clusters' => $clusters,
            'zones' => $zones,
            'roles' => array_column(Role::cases(), 'value'),
        ]);
    }

    public function store(TeamData $data, SaveTeamAction $save): RedirectResponse
    {
        $save->handle($data);

        return back()->with('success', __('Team saved.'));
    }

    public function update(Team $team, TeamData $data, SaveTeamAction $save): RedirectResponse
    {
        $save->handle($data, $team);

        return back()->with('success', __('Team saved.'));
    }

    public function destroy(Team $team): RedirectResponse
    {
        // Members and scopes cascade; the delete itself is audited (LogsActivity).
        $team->delete();

        return back()->with('success', __('Team deleted.'));
    }
}
