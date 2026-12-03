<?php

declare(strict_types=1);

namespace Modules\Core\Http\Controllers;

use App\Models\User;
use Illuminate\Http\RedirectResponse;
use Illuminate\Http\Request;
use Inertia\Inertia;
use Modules\Core\Actions\CreateApiTokenAction;
use Modules\Core\Enums\ApiAbility;
use Modules\Core\Models\PersonalAccessToken;

/**
 * Personal API tokens of the signed-in user (Profile → API tokens, docs/08, docs/16 C28).
 */
final class ApiTokenController
{
    /**
     * Profile page props: the user's tokens and the abilities they may grant.
     *
     * @return array{apiTokens: list<array<string, mixed>>, apiAbilities: list<string>, apiTokensAllowed: bool}
     */
    public static function props(User $user): array
    {
        return [
            'apiTokens' => self::rows($user),
            'apiAbilities' => ApiAbility::grantableTo($user),
            'apiTokensAllowed' => $user->allow_api_tokens,
        ];
    }

    /**
     * @return list<array<string, mixed>>
     */
    public static function rows(User $user): array
    {
        return PersonalAccessToken::query()->whereMorphedTo('tokenable', $user)->latest()->get()
            ->map(fn (PersonalAccessToken $token): array => CreateApiTokenAction::present($token))->values()->all();
    }

    public function store(Request $request, CreateApiTokenAction $create): RedirectResponse
    {
        /** @var User $user */
        $user = $request->user();
        $token = $create->handle($user, $request->all());

        // Shown once: only the hash is stored.
        Inertia::flash('apiToken', $token->plainTextToken);

        return back()->with('success', __('API token created.'));
    }

    public function destroy(Request $request, string $tokenId): RedirectResponse
    {
        /** @var User $user */
        $user = $request->user();
        CreateApiTokenAction::revoke($user, $tokenId);

        return back()->with('success', __('API token revoked.'));
    }
}
