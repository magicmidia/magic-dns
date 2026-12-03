<?php

declare(strict_types=1);

namespace Modules\Core\Support;

use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\Http;
use Laravel\Socialite\Facades\Socialite;
use LightSaml\Context\Model\DeserializationContext;
use LightSaml\Model\Metadata\EntityDescriptor;
use Modules\Core\Settings\SsoSettings;
use RuntimeException;
use SocialiteProviders\Saml2\Provider;
use Throwable;

/**
 * SAML 2.0 service provider (docs/16 C21) on socialiteproviders/saml2, configured from SsoSettings. The IdP
 * metadata is fetched by Laravel's HTTP client (cached 1 h) and handed to the provider as XML.
 */
final class Saml
{
    public static function provider(): Provider
    {
        $settings = app(SsoSettings::class);
        if (! $settings->enabled || $settings->idp_metadata_url === null) {
            throw new RuntimeException(__('SSO is not configured.'));
        }

        config(['services.saml2' => [
            'client_id' => '', 'client_secret' => '', 'redirect' => url('/sso/acs'),
            'metadata' => self::metadata($settings->idp_metadata_url),
            'sp_entityid' => url('/sso/metadata'),
            'sp_acs' => 'sso/acs',
            // Repeated assertion ids are refused for a day (replay protection with the stateless ACS).
            'validation' => ['repeated_id_ttl' => 86400, 'clock_skew' => 120],
        ]]);
        Socialite::forgetDrivers(); // Octane workers keep the manager between requests

        /** @var Provider $provider */
        $provider = Socialite::driver('saml2');

        return $provider;
    }

    public static function metadata(string $url, bool $fresh = false): string
    {
        $key = 'sso:idp-metadata:'.sha1($url);
        if ($fresh) {
            Cache::forget($key);
        }

        return Cache::remember($key, 3600, fn (): string => Http::timeout(10)->connectTimeout(5)->get($url)->throw()->body());
    }

    /**
     * "Testar conexão": downloads and parses the metadata.
     *
     * @return array{ok: bool, entity_id: string|null, sso_url: string|null, certificates: int, error: string|null}
     */
    public static function test(string $url): array
    {
        try {
            $descriptor = new EntityDescriptor;
            $context = new DeserializationContext;
            $context->getDocument()->loadXML(self::metadata($url, fresh: true));
            $descriptor->deserialize($context->getDocument()->firstChild, $context);
            $idp = $descriptor->getFirstIdpSsoDescriptor();
            if ($idp === null) {
                throw new RuntimeException(__('The metadata has no identity provider descriptor.'));
            }

            return [
                'ok' => true,
                'entity_id' => $descriptor->getEntityID(),
                'sso_url' => $idp->getFirstSingleSignOnService()?->getLocation(),
                'certificates' => count($idp->getAllKeyDescriptors()),
                'error' => null,
            ];
        } catch (Throwable $e) {
            return ['ok' => false, 'entity_id' => null, 'sso_url' => null, 'certificates' => 0, 'error' => $e instanceof RuntimeException ? $e->getMessage() : class_basename($e)];
        }
    }
}
