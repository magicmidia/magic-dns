<?php

declare(strict_types=1);

use App\Models\User;
use Illuminate\Support\Facades\Http;
use LightSaml\ClaimTypes;
use LightSaml\Context\Model\SerializationContext;
use LightSaml\Credential\KeyHelper;
use LightSaml\Credential\X509Certificate;
use LightSaml\Helper;
use LightSaml\Model\Assertion\Assertion;
use LightSaml\Model\Assertion\Attribute;
use LightSaml\Model\Assertion\AttributeStatement;
use LightSaml\Model\Assertion\AudienceRestriction;
use LightSaml\Model\Assertion\AuthnContext;
use LightSaml\Model\Assertion\AuthnStatement;
use LightSaml\Model\Assertion\Conditions;
use LightSaml\Model\Assertion\Issuer;
use LightSaml\Model\Assertion\NameID;
use LightSaml\Model\Assertion\Subject;
use LightSaml\Model\Assertion\SubjectConfirmation;
use LightSaml\Model\Assertion\SubjectConfirmationData;
use LightSaml\Model\Protocol\Response as SamlResponse;
use LightSaml\Model\Protocol\Status;
use LightSaml\Model\Protocol\StatusCode;
use LightSaml\Model\XmlDSig\SignatureWriter;
use LightSaml\SamlConstants;
use Modules\Core\Enums\AuthMethod;
use Modules\Core\Settings\SsoSettings;
use Modules\Core\Support\OpenSsl;

const SAML_IDP = 'https://idp.corp.test/saml';

/**
 * Test-only IdP signing pair (and a second key), generated once per run: the repo ignores *.key / *.pem files.
 *
 * @return array{key: string, cert: string, other: string}
 */
function samlKeys(): array
{
    static $keys = null;

    return $keys ??= OpenSsl::withConfig(function (string $config): array {
        $options = ['config' => $config, 'digest_alg' => 'sha256'];
        $key = OpenSsl::newKey(['private_key_type' => OPENSSL_KEYTYPE_RSA, 'private_key_bits' => 2048]);
        $csr = openssl_csr_new(['commonName' => 'MagicDNS test IdP'], $key, $options);
        openssl_x509_export(openssl_csr_sign($csr, null, $key, 1, $options), $cert);

        return ['key' => OpenSsl::privatePem($key), 'cert' => $cert,
            'other' => OpenSsl::privatePem(OpenSsl::newKey(['private_key_type' => OPENSSL_KEYTYPE_RSA, 'private_key_bits' => 2048]))];
    });
}

beforeEach(function () {
    $der = preg_replace('/-----[A-Z ]+-----|\s+/', '', samlKeys()['cert']);
    Http::fake(['idp.corp.test/*' => Http::response('<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" xmlns:ds="http://www.w3.org/2000/09/xmldsig#" entityID="'.SAML_IDP.'">'
        .'<md:IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol"><md:KeyDescriptor use="signing"><ds:KeyInfo><ds:X509Data><ds:X509Certificate>'.$der.'</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor>'
        .'<md:SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="https://idp.corp.test/sso"/></md:IDPSSODescriptor></md:EntityDescriptor>')]);

    tap(app(SsoSettings::class), function (SsoSettings $s): void {
        $s->enabled = true;
        $s->idp_metadata_url = SAML_IDP.'/metadata';
        $s->group_roles = ['dns-admins' => 'admin'];
    })->save();
});

/**
 * A SAMLResponse as the IdP would POST it: assertion signed with the IdP key (or $keyPem).
 *
 * @param  list<string>  $groups
 */
function samlResponse(array $groups, string $email = 'ana@corp.test', ?string $keyPem = null): string
{
    $acs = url('/sso/acs');
    $cert = (new X509Certificate)->loadPem(samlKeys()['cert']);
    $key = KeyHelper::createPrivateKey($keyPem ?? samlKeys()['key'], null);

    $assertion = (new Assertion)->setId(Helper::generateID())->setIssueInstant(new DateTime)->setIssuer(new Issuer(SAML_IDP))
        ->setSubject((new Subject)->setNameID(new NameID('subject-'.$email, SamlConstants::NAME_ID_FORMAT_PERSISTENT))
            ->addSubjectConfirmation((new SubjectConfirmation)->setMethod(SamlConstants::CONFIRMATION_METHOD_BEARER)
                ->setSubjectConfirmationData((new SubjectConfirmationData)->setNotOnOrAfter(new DateTime('+5 minutes'))->setRecipient($acs))))
        ->setConditions((new Conditions)->setNotBefore(new DateTime('-1 minute'))->setNotOnOrAfter(new DateTime('+5 minutes'))
            ->addItem(new AudienceRestriction([url('/sso/metadata')])))
        ->addItem((new AttributeStatement)->addAttribute(new Attribute(ClaimTypes::EMAIL_ADDRESS, $email))
            ->addAttribute(new Attribute(ClaimTypes::NAME, 'Ana Lima'))->addAttribute(new Attribute('groups', $groups)))
        ->addItem((new AuthnStatement)->setAuthnInstant(new DateTime)->setSessionIndex('s-1')
            ->setAuthnContext((new AuthnContext)->setAuthnContextClassRef(SamlConstants::AUTHN_CONTEXT_PASSWORD_PROTECTED_TRANSPORT)));
    $assertion->setSignature(new SignatureWriter($cert, $key));

    $response = (new SamlResponse)->setID(Helper::generateID())->setIssueInstant(new DateTime)->setIssuer(new Issuer(SAML_IDP))
        ->setDestination($acs)->setStatus(new Status(new StatusCode(SamlConstants::STATUS_SUCCESS)))->addAssertion($assertion);
    $context = new SerializationContext;
    $response->serialize($context->getDocument(), $context);

    return base64_encode((string) $context->getDocument()->saveXML());
}

it('signs in with a signed assertion and provisions the account with the mapped role', function () {
    $this->post('/sso/acs', ['SAMLResponse' => samlResponse(['staff', 'dns-admins'])])->assertRedirect('/');

    $user = User::query()->where('email', 'ana@corp.test')->sole();
    expect($user->auth_method)->toBe(AuthMethod::Sso)->and($user->hasRole('admin'))->toBeTrue();
    $this->assertAuthenticatedAs($user);
});

it('refuses a user without a mapped group and an assertion signed by another key', function () {
    $this->post('/sso/acs', ['SAMLResponse' => samlResponse(['staff'])])->assertRedirect('/login');
    $this->assertGuest();

    $this->post('/sso/acs', ['SAMLResponse' => samlResponse(['dns-admins'], 'eve@corp.test', samlKeys()['other'])])->assertRedirect('/login');

    $this->assertGuest();
    expect(User::query()->whereIn('email', ['ana@corp.test', 'eve@corp.test'])->exists())->toBeFalse();
});
