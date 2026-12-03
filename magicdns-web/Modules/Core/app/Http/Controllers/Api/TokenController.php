<?php

declare(strict_types=1);

namespace Modules\Core\Http\Controllers\Api;

use App\Models\User;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use Illuminate\Http\Response;
use Modules\Core\Actions\CreateApiTokenAction;
use Modules\Core\Models\PersonalAccessToken;

/**
 * API v1 token management (docs/08, Terraform provider / Ansible collection): the calling account's own tokens.
 * Ability `tokens:manage`; a token never mints a token broader than itself.
 */
final class TokenController
{
    public function index(Request $request): JsonResponse
    {
        /** @var User $user */
        $user = $request->user();

        return response()->json(['data' => PersonalAccessToken::query()->whereMorphedTo('tokenable', $user)->latest()->get()
            ->map(fn (PersonalAccessToken $token): array => CreateApiTokenAction::present($token))->values()]);
    }

    /**
     * The plain-text token is returned once, in `token`.
     */
    public function store(Request $request, CreateApiTokenAction $create): JsonResponse
    {
        /** @var User $user */
        $user = $request->user();
        $token = $create->handle($user, $request->all());

        /** @var PersonalAccessToken $model */
        $model = $token->accessToken;

        return response()->json(['data' => CreateApiTokenAction::present($model), 'token' => $token->plainTextToken], 201);
    }

    public function destroy(Request $request, string $token): Response
    {
        /** @var User $user */
        $user = $request->user();
        CreateApiTokenAction::revoke($user, $token);

        return response()->noContent();
    }
}
