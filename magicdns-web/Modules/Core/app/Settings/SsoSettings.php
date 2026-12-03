<?php

declare(strict_types=1);

namespace Modules\Core\Settings;

use Illuminate\Validation\Rule;
use Modules\Core\Enums\Role;
use Spatie\LaravelSettings\Settings;

/**
 * SAML 2.0 single sign-on (docs/16 C21, decision 8-2: socialiteproviders/saml2).
 */
class SsoSettings extends Settings
{
    public bool $enabled;

    /** IdP metadata URL (entity id, SSO endpoint and signing certificate come from it). */
    public ?string $idp_metadata_url;

    /** Assertion attribute that carries the user's groups. */
    public string $groups_attribute;

    /**
     * IdP group → role value; a user with no mapped group is refused.
     *
     * @var array<string, string>
     */
    public array $group_roles;

    /** Only accounts with `emergency_access` may still sign in with a password. */
    public bool $sso_required;

    public static function group(): string
    {
        return 'sso';
    }

    /**
     * @return array<string, list<mixed>>
     */
    public static function rules(): array
    {
        return [
            'enabled' => ['required', 'boolean'],
            'idp_metadata_url' => ['nullable', 'required_if_accepted:enabled', 'url:https,http', 'max:500'],
            'groups_attribute' => ['required', 'string', 'max:200'],
            'group_roles' => ['present', 'array', 'max:100'],
            'group_roles.*' => ['string', Rule::in(array_column(Role::cases(), 'value'))],
            'sso_required' => ['required', 'boolean'],
        ];
    }
}
