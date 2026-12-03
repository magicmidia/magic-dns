<?php

declare(strict_types=1);

namespace Modules\Core\Http\Controllers;

use App\Models\User;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\RedirectResponse;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\Log;
use Illuminate\Support\Str;
use LightSaml\Model\Assertion\Attribute;
use Modules\Core\Enums\AuthMethod;
use Modules\Core\Enums\LoginEventType;
use Modules\Core\Enums\Role;
use Modules\Core\Listeners\AuthActivitySubscriber;
use Modules\Core\Settings\SsoSettings;
use Modules\Core\Support\LoginEvents;
use Modules\Core\Support\Saml;
use SocialiteProviders\Saml2\User as SamlUser;
use Symfony\Component\HttpFoundation\Response;
use Throwable;

/**
 * SAML 2.0 sign-in (docs/16 C21): `/sso/login` → IdP → `/sso/acs`. Accounts are provisioned on the first sign-in
 * with the role mapped from the IdP groups; no mapped group = refused.
 */
final class SsoController
{
    /**
     * Login page props: the "Sign in with SSO" button, and whether the password form is emergency-only.
     *
     * @return array{sso: array{enabled: bool, required: bool}}
     */
    public static function loginProps(): array
    {
        try {
            $settings = app(SsoSettings::class);

            return ['sso' => ['enabled' => $settings->enabled && $settings->idp_metadata_url !== null, 'required' => $settings->enabled && $settings->sso_required]];
        } catch (Throwable) {
            return ['sso' => ['enabled' => false, 'required' => false]];
        }
    }

    public function login(): Response
    {
        abort_unless(self::loginProps()['sso']['enabled'], 404);

        return Saml::provider()->redirect();
    }

    public function metadata(): Response
    {
        abort_unless(self::loginProps()['sso']['enabled'], 404);

        return Saml::provider()->getServiceProviderMetadata();
    }

    /**
     * Assertion consumer. Stateless: the IdP POSTs cross-site, so the SameSite=Lax session cookie is not sent; the
     * signature, issuer, recipient, validity window and repeated-id checks still apply.
     */
    public function acs(Request $request, SsoSettings $settings): RedirectResponse
    {
        abort_unless(self::loginProps()['sso']['enabled'], 404);

        try {
            /** @var SamlUser $saml */
            $saml = Saml::provider()->stateless()->user();
        } catch (Throwable $e) {
            Log::warning('saml assertion refused', ['error' => $e::class, 'message' => $e->getMessage()]);
            LoginEvents::record(LoginEventType::Sso, null, false);

            return redirect()->route('login')->withErrors(['email' => __('The SSO sign-in could not be verified.')]);
        }

        $email = Str::lower((string) $saml->getEmail());
        $role = self::mappedRole($saml, $settings);
        $user = User::query()->where('sso_subject', (string) $saml->getId())->first()
            ?? ($email !== '' ? User::query()->where('email', $email)->first() : null);

        if ($role === null || $email === '' || ($user !== null && ! $user->canAccess())) {
            LoginEvents::record(LoginEventType::Sso, $user, false, $email);

            return redirect()->route('login')->withErrors(['email' => __('Your SSO account is not allowed to use this panel.')]);
        }

        if ($user === null) {
            $user = new User;
            $user->forceFill([
                'name' => (string) ($saml->getName() ?: trim($saml->getFirstName().' '.$saml->getLastName()) ?: $email),
                'email' => $email,
                'password' => Str::password(48), // never used: SSO accounts cannot sign in with a password
                'auth_method' => AuthMethod::Sso,
            ]);
        }
        $user->forceFill(['sso_subject' => (string) $saml->getId()])->save();
        // The IdP is the source of truth for SSO accounts' roles; local accounts keep theirs.
        if ($user->auth_method === AuthMethod::Sso) {
            $user->syncRoles([$role->value]);
        }

        $request->attributes->set(AuthActivitySubscriber::VIA_SSO, true);
        Auth::guard('web')->login($user);
        $request->session()->regenerate();

        return redirect()->intended(PreferencesController::home($user));
    }

    public function test(Request $request, SsoSettings $settings): JsonResponse
    {
        $url = (string) $request->validate(['idp_metadata_url' => ['nullable', 'url:https,http']])['idp_metadata_url'] ?: (string) $settings->idp_metadata_url;
        abort_if($url === '', 422, __('SSO is not configured.'));

        return response()->json(Saml::test($url));
    }

    /**
     * First IdP group (in the assertion's order) present in the group → role map.
     */
    public static function mappedRole(SamlUser $saml, SsoSettings $settings): ?Role
    {
        $groups = [];
        foreach ((array) $saml->getRaw() as $attribute) {
            if ($attribute instanceof Attribute && in_array($settings->groups_attribute, [$attribute->getName(), $attribute->getFriendlyName()], true)) {
                $groups = [...$groups, ...array_map('strval', $attribute->getAllAttributeValues())];
            }
        }

        foreach ($groups as $group) {
            if (isset($settings->group_roles[$group]) && ($role = Role::tryFrom($settings->group_roles[$group])) !== null) {
                return $role;
            }
        }

        return null;
    }
}
