<?php

declare(strict_types=1);

namespace Modules\Core\Http\Controllers;

use App\Models\User;
use Illuminate\Http\RedirectResponse;
use Illuminate\Http\Request;
use Illuminate\Validation\Rule;
use Inertia\Inertia;
use Laravel\Sanctum\PersonalAccessToken;
use Modules\Core\Enums\ApiAbility;

/**
 * Personal API tokens of the signed-in user (Profile → API tokens, docs/08).
 */
final class ApiTokenController
{
    /**
     * Profile page props: the user's tokens and the abilities they may grant.
     *
     * @return array{apiTokens: list<array<string, mixed>>, apiAbilities: list<string>}
     */
    public static function props(User $user): array
    {
        return [
            'apiTokens' => $user->tokens()->latest()->get()->map(fn (PersonalAccessToken $token): array => [
                'id' => $token->id,
                'name' => $token->name,
                'abilities' => $token->abilities,
                'last_used_at' => $token->last_used_at?->toIso8601String(),
                'expires_at' => $token->expires_at?->toIso8601String(),
                'created_at' => $token->created_at?->toIso8601String(),
            ])->values()->all(),
            'apiAbilities' => ApiAbility::grantableTo($user),
        ];
    }

    public function store(Request $request): RedirectResponse
    {
        /** @var User $user */
        $user = $request->user();

        $data = $request->validate([
            'name' => ['required', 'string', 'max:100'],
            'abilities' => ['required', 'array', 'min:1'],
            // Only abilities backed by a permission the user holds; the API checks both again per request.
            'abilities.*' => ['string', 'distinct', Rule::in(ApiAbility::grantableTo($user))],
            'expires_in_days' => ['nullable', 'integer', 'between:1,3650'],
        ]);

        $expiresAt = isset($data['expires_in_days']) ? now()->addDays((int) $data['expires_in_days']) : null;
        $token = $user->createToken($data['name'], $data['abilities'], $expiresAt);

        activity()->performedOn($user)->withProperties(['name' => $data['name'], 'abilities' => $data['abilities']])->log('api token created');

        // Shown once: only the hash is stored.
        Inertia::flash('apiToken', $token->plainTextToken);

        return back()->with('success', __('API token created.'));
    }

    public function destroy(Request $request, string $tokenId): RedirectResponse
    {
        /** @var User $user */
        $user = $request->user();

        // Scoped to the user's own tokens: someone else's id is a 404.
        $token = $user->tokens()->whereKey($tokenId)->firstOrFail();
        $token->delete();

        activity()->performedOn($user)->withProperties(['name' => $token->name])->log('api token revoked');

        return back()->with('success', __('API token revoked.'));
    }
}
