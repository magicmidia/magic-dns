<?php

declare(strict_types=1);

namespace Modules\Core\Actions;

use App\Models\User;
use Illuminate\Support\Facades\Validator;
use Illuminate\Validation\Rule;
use Illuminate\Validation\ValidationException;
use Laravel\Sanctum\NewAccessToken;
use Modules\Core\Enums\ApiAbility;
use Modules\Core\Listeners\AuthActivitySubscriber;
use Modules\Core\Models\PersonalAccessToken;

/**
 * Creates a personal API token (docs/08, docs/16 C28): abilities backed by the owner's permissions, optional expiry
 * and zone list. Created from an API token (Terraform/Ansible), the new one can never exceed the caller: abilities,
 * zones and expiry are bounded by the current token.
 */
final class CreateApiTokenAction
{
    /**
     * @param  array<string, mixed>  $input
     *
     * @throws ValidationException
     */
    public function handle(User $user, array $input): NewAccessToken
    {
        if (! $user->allow_api_tokens) {
            throw ValidationException::withMessages(['name' => __('API tokens are disabled for this account.')]);
        }

        $current = $user->currentAccessToken();
        $parent = $current instanceof PersonalAccessToken ? $current : null;
        $grantable = ApiAbility::grantableTo($user);
        if ($parent !== null) {
            $grantable = array_values(array_filter($grantable, fn (string $ability): bool => $parent->can($ability)));
        }

        $data = Validator::make($input, [
            'name' => ['required', 'string', 'max:100'],
            'abilities' => ['required', 'array', 'min:1'],
            // Only abilities backed by a permission the user holds; the API checks both again per request.
            'abilities.*' => ['string', 'distinct', Rule::in($grantable)],
            'expires_in_days' => [$parent?->expires_at !== null ? 'required' : 'nullable', 'integer', 'between:1,3650'],
            'zone_ids' => [$parent?->zone_ids !== null ? 'required' : 'nullable', 'array', 'min:1', 'max:1000'],
            // shortcut: validates against Zones' table directly (no Zones read contract for existence).
            'zone_ids.*' => ['string', 'distinct', Rule::exists('zones', 'id'), ...($parent?->zone_ids !== null ? [Rule::in($parent->zone_ids)] : [])],
        ])->validate();

        $expiresAt = isset($data['expires_in_days']) ? now()->addDays((int) $data['expires_in_days']) : null;
        if ($parent?->expires_at !== null && $expiresAt?->gt($parent->expires_at)) {
            $expiresAt = $parent->expires_at;
        }

        $token = $user->createToken($data['name'], $data['abilities'], $expiresAt);
        $token->accessToken->forceFill(['zone_ids' => isset($data['zone_ids']) ? array_values($data['zone_ids']) : null])->save();

        activity()->performedOn($user)->withProperties(['name' => $data['name'], 'abilities' => $data['abilities'], 'zone_ids' => $data['zone_ids'] ?? null])->log('api token created');
        AuthActivitySubscriber::alert($user, 'token_created', ['token' => (string) $data['name']]);

        return $token;
    }

    /**
     * Revokes one of $user's tokens (someone else's id is a 404).
     */
    public static function revoke(User $user, string $tokenId): void
    {
        $token = $user->tokens()->whereKey($tokenId)->firstOrFail();
        $token->delete();

        activity()->performedOn($user)->withProperties(['name' => $token->name])->log('api token revoked');
        AuthActivitySubscriber::alert($user, 'token_revoked', ['token' => (string) $token->name]);
    }

    /**
     * @return array<string, mixed>
     */
    public static function present(PersonalAccessToken $token): array
    {
        return [
            'id' => $token->id,
            'name' => $token->name,
            'abilities' => $token->abilities,
            'zone_ids' => $token->zone_ids,
            'last_used_at' => $token->last_used_at?->toIso8601String(),
            'expires_at' => $token->expires_at?->toIso8601String(),
            'created_at' => $token->created_at?->toIso8601String(),
        ];
    }
}
