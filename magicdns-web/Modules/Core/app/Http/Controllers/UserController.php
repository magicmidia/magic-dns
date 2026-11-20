<?php

declare(strict_types=1);

namespace Modules\Core\Http\Controllers;

use App\Models\User;
use Illuminate\Http\RedirectResponse;
use Illuminate\Http\Request;
use Inertia\Inertia;
use Inertia\Response;
use Modules\Core\Actions\SaveUserAction;
use Modules\Core\Data\UserData;
use Modules\Core\Enums\Role;

final class UserController
{
    public function index(): Response
    {
        return Inertia::render('Core::Users', [
            'users' => User::query()->orderBy('name')->get()
                ->map(fn (User $u): array => [
                    'id' => $u->id,
                    'name' => $u->name,
                    'email' => $u->email,
                    'role' => $u->getRoleNames()->first(),
                    'two_factor_enabled' => $u->two_factor_confirmed_at !== null,
                ]),
            'roles' => array_column(Role::cases(), 'value'),
        ]);
    }

    public function store(UserData $data, SaveUserAction $save): RedirectResponse
    {
        $save->handle($data);

        return back()->with('success', __('User saved.'));
    }

    public function update(User $user, UserData $data, SaveUserAction $save, Request $request): RedirectResponse
    {
        $save->handle($data, $user, $request->user());

        return back()->with('success', __('User saved.'));
    }

    public function destroy(User $user, Request $request): RedirectResponse
    {
        if ($request->user()?->is($user)) {
            return back()->withErrors(['user' => __('You cannot delete your own account.')]);
        }

        $user->delete();

        return back()->with('success', __('User deleted.'));
    }
}
