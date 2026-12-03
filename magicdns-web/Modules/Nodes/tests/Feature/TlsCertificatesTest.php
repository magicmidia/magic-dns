<?php

declare(strict_types=1);

use Illuminate\Http\Client\Request;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\Facades\Queue;
use Illuminate\Support\Sleep;
use Modules\Core\Enums\Role;
use Modules\Core\Support\OpenSsl;
use Modules\Core\Support\Secrets;
use Modules\Nodes\Actions\IssueAcmeCertificateAction;
use Modules\Nodes\Jobs\IssueTlsCertificateJob;
use Modules\Nodes\Models\Cluster;
use Modules\Nodes\Models\Node;
use Modules\Nodes\Models\NodeConfig;
use Modules\Nodes\Models\TlsCertificate;
use Modules\Nodes\Settings\AcmeSettings;
use Modules\Nodes\Support\Acme\AcmeClient;
use Modules\Nodes\Support\CertificateChain;
use Modules\Zones\Models\Record;

const ACME = 'https://acme.test';

/**
 * Self-signed CA (or leaf signed by $ca) for the fake ACME server and the upload tests.
 *
 * @return array{0: OpenSSLCertificate, 1: OpenSSLAsymmetricKey}
 */
function testCert(string $cn, ?array $ca = null, ?string $csrPem = null): array
{
    return OpenSsl::withConfig(function (string $config) use ($cn, $ca, $csrPem): array {
        $key = OpenSsl::newP256Key();
        $csr = $csrPem ?? openssl_csr_new(['commonName' => $cn], $key, ['config' => $config, 'digest_alg' => 'sha256']);
        $cert = openssl_csr_sign($csr, $ca[0] ?? null, $ca[1] ?? $key, 30, ['config' => $config, 'digest_alg' => 'sha256'], random_int(1, PHP_INT_MAX));

        return [$cert, $key];
    });
}

function jws(Request $request): array
{
    $body = $request->data();
    $decode = fn (string $v): string => (string) base64_decode(strtr($v, '-_', '+/'), true);

    return [
        'protected' => json_decode($decode($body['protected']), true),
        'payload' => $body['payload'] === '' ? null : json_decode($decode($body['payload']), true),
        'signed' => $body['protected'].'.'.$body['payload'],
        'signature' => $decode($body['signature']),
    ];
}

/**
 * ES256 check against the JWK: raw r‖s → DER, uncompressed point → SPKI.
 */
function verifiesWith(array $jws, array $jwk): bool
{
    $b = fn (string $v): string => (string) base64_decode(strtr($v, '-_', '+/'), true);
    $spki = hex2bin('3059301306072a8648ce3d020106082a8648ce3d030107034200').chr(4).$b($jwk['x']).$b($jwk['y']);
    $int = fn (string $v): string => (($v = ltrim($v, "\0")) !== '' && ord($v[0]) > 0x7F ? "\0".$v : $v);
    [$r, $s] = [$int(substr($jws['signature'], 0, 32)), $int(substr($jws['signature'], 32))];
    $seq = chr(2).chr(strlen($r)).$r.chr(2).chr(strlen($s)).$s;
    $pem = "-----BEGIN PUBLIC KEY-----\n".chunk_split(base64_encode($spki), 64)."-----END PUBLIC KEY-----\n";

    return strlen($jws['signature']) === 64 && openssl_verify($jws['signed'], chr(0x30).chr(strlen($seq)).$seq, $pem, OPENSSL_ALGO_SHA256) === 1;
}

/**
 * Fake RFC 8555 CA: checks every JWS (nonce, url, jwk/kid, signature), signs the CSR it receives.
 */
function fakeAcme(array &$state, string $authzOutcome = 'valid'): void
{
    $ca = testCert('Fake ACME CA');
    $state += ['identifier' => 'dns.corp.test', 'nonce' => 0, 'jwk' => null, 'badNonce' => true, 'responded' => false, 'checked' => 0];
    $reply = function (array $json, int $status = 200, array $headers = []) use (&$state) {
        return Http::response($json, $status, ['Replay-Nonce' => 'n'.(++$state['nonce']), ...$headers]);
    };

    Http::preventStrayRequests();
    Http::fake(function (Request $request) use (&$state, $ca, $reply, $authzOutcome) {
        $url = $request->url();
        if ($url === ACME.'/directory') {
            return Http::response(['newNonce' => ACME.'/nonce', 'newAccount' => ACME.'/account', 'newOrder' => ACME.'/order']);
        }
        if ($request->method() === 'HEAD') {
            return $reply([]);
        }

        $jws = jws($request);
        expect($request->header('Content-Type')[0])->toBe('application/jose+json')
            ->and($jws['protected']['alg'])->toBe('ES256')
            ->and($jws['protected']['url'])->toBe($url)
            ->and($jws['protected']['nonce'])->toBe('n'.$state['nonce']);
        if ($url === ACME.'/account') {
            expect($jws['protected'])->toHaveKey('jwk')->not->toHaveKey('kid')
                ->and($jws['payload']['termsOfServiceAgreed'])->toBeTrue();
            $state['jwk'] = $jws['protected']['jwk'];
        } else {
            expect($jws['protected']['kid'])->toBe(ACME.'/acct/1')->and($jws['protected'])->not->toHaveKey('jwk');
        }
        expect(verifiesWith($jws, $state['jwk']))->toBeTrue();
        $state['checked']++;

        return match ($url) {
            ACME.'/account' => $reply(['status' => 'valid'], 201, ['Location' => ACME.'/acct/1']),
            ACME.'/order' => $state['badNonce'] && ! ($state['badNonce'] = false)
                ? $reply(['type' => 'urn:ietf:params:acme:error:badNonce', 'detail' => 'stale'], 400)
                : $reply(['status' => 'pending', 'authorizations' => [ACME.'/authz/1'], 'finalize' => ACME.'/finalize/1'], 201, ['Location' => ACME.'/order/1']),
            ACME.'/authz/1' => $reply($state['responded']
                ? ['status' => $authzOutcome, 'challenges' => [['type' => 'dns-01', 'error' => ['type' => 'urn:ietf:params:acme:error:unauthorized', 'detail' => 'Incorrect TXT record']]]]
                : ['status' => 'pending', 'identifier' => ['type' => 'dns', 'value' => $state['identifier']],
                    'challenges' => [['type' => 'http-01', 'url' => ACME.'/chall/h', 'token' => 'x'], ['type' => 'dns-01', 'url' => ACME.'/chall/1', 'token' => 'tok-1']]]),
            ACME.'/chall/1' => (function () use (&$state, $reply, $jws) {
                // The TXT must be published (and its value right) when the CA is told to check.
                $thumb = AcmeClient::b64url(hash('sha256', json_encode($state['jwk'], JSON_UNESCAPED_SLASHES), true));
                expect($jws['payload'])->toBe([])
                    ->and(Record::query()->where('name', '_acme-challenge.dns.corp.test.')->where('type', 'TXT')->value('content'))
                    ->toBe(AcmeClient::b64url(hash('sha256', 'tok-1.'.$thumb, true)));
                $state['responded'] = true;

                return $reply(['status' => 'processing']);
            })(),
            ACME.'/finalize/1' => (function () use (&$state, $reply, $jws, $ca) {
                $csr = "-----BEGIN CERTIFICATE REQUEST-----\n".chunk_split(base64_encode((string) base64_decode(strtr($jws['payload']['csr'], '-_', '+/'))), 64)."-----END CERTIFICATE REQUEST-----\n";
                expect(openssl_csr_get_subject($csr)['CN'])->toBe('dns.corp.test');
                [$leaf] = testCert('', $ca, $csr);
                openssl_x509_export($leaf, $leafPem);
                openssl_x509_export($ca[0], $caPem);
                $state['chain'] = $leafPem.$caPem;

                return $reply(['status' => 'processing']);
            })(),
            ACME.'/order/1' => $reply(['status' => 'valid', 'certificate' => ACME.'/cert/1']),
            ACME.'/cert/1' => Http::response($state['chain'], 200, ['Replay-Nonce' => 'n'.(++$state['nonce']), 'Content-Type' => 'application/pem-certificate-chain']),
            default => $reply(['type' => 'urn:ietf:params:acme:error:malformed', 'detail' => 'unexpected '.$url], 404),
        };
    });
}

beforeEach(function () {
    config(['nodes.acme.directory_url' => ACME.'/directory', 'nodes.acme.propagation_timeout' => 0, 'nodes.acme.poll_attempts' => 3, 'nodes.acme.contact_email' => 'ops@corp.test']);
    // docs/16 C36: directory and contact come from AcmeSettings.
    app(AcmeSettings::class)->fill(['directory_url' => ACME.'/directory', 'contact_email' => 'ops@corp.test'])->save();
    Sleep::fake();
    $this->actingAs(userWithRole(Role::Admin));
    $this->post('/zones', ['name' => 'corp.test', 'soa_primary_ns' => 'ns1.corp.test', 'soa_admin_email' => 'h@corp.test'])->assertSessionHasNoErrors();
});

it('issues a certificate through the full ACME DNS-01 flow and cleans up the TXT', function () {
    $state = [];
    fakeAcme($state);
    Queue::fake();
    $this->post('/security/certificates/acme', ['name' => 'Edge', 'domains' => ['DNS.corp.test.']])->assertSessionHasNoErrors();
    $certificate = TlsCertificate::query()->sole();
    Queue::assertPushed(IssueTlsCertificateJob::class);

    (new IssueTlsCertificateJob($certificate->id))->handle(app(IssueAcmeCertificateAction::class));
    $certificate->refresh();
    $row = DB::selectOne('SELECT * FROM gw_v1_tls_certificates WHERE cert_id = ?', [$certificate->id]);
    $keyPem = Secrets::decrypt($row->private_key, 'tls:'.$certificate->id);

    expect($certificate->status->value)->toBe('valid')
        ->and($certificate->last_error)->toBeNull()
        ->and($certificate->domains)->toBe(['dns.corp.test'])
        ->and(substr_count($row->cert_pem, 'BEGIN CERTIFICATE'))->toBe(2)
        ->and($keyPem)->toContain('BEGIN PRIVATE KEY')
        ->and(openssl_x509_check_private_key($row->cert_pem, $keyPem))->toBeTrue()
        ->and($state['checked'])->toBeGreaterThanOrEqual(8)
        ->and($state['badNonce'])->toBeFalse()
        ->and(Record::query()->where('type', 'TXT')->count())->toBe(0);
});

it('records the CA error, cleans up and marks the certificate failed', function () {
    $state = [];
    fakeAcme($state, authzOutcome: 'invalid');
    $certificate = TlsCertificate::query()->create(['name' => 'Edge', 'domains' => ['dns.corp.test'], 'source' => 'acme', 'status' => 'pending']);

    $job = new IssueTlsCertificateJob($certificate->id);
    expect(fn () => $job->handle(app(IssueAcmeCertificateAction::class)))->toThrow(RuntimeException::class, 'Incorrect TXT record');
    $job->failed(new RuntimeException('Authorization invalid: Incorrect TXT record'));

    expect($certificate->refresh()->status->value)->toBe('failed')
        ->and($certificate->last_error)->toContain('Incorrect TXT record')
        ->and(Record::query()->where('type', 'TXT')->count())->toBe(0)
        ->and(DB::select('SELECT 1 FROM gw_v1_tls_certificates'))->toBe([]);
});

it('fails clearly when no native zone holds the domain', function () {
    $state = ['identifier' => 'dns.other.test'];
    fakeAcme($state);
    $certificate = TlsCertificate::query()->create(['name' => 'X', 'domains' => ['dns.other.test'], 'source' => 'acme', 'status' => 'pending']);

    expect(fn () => app(IssueAcmeCertificateAction::class)->handle($certificate))
        ->toThrow(RuntimeException::class, 'dns.other.test');
});

it('uploads custom certificates after checking the chain and the key', function () {
    $ca = testCert('Corp CA');
    [$leaf, $key] = OpenSsl::withConfig(function (string $config) use ($ca): array {
        $key = OpenSsl::newP256Key();
        $csr = openssl_csr_new(['commonName' => 'doh.corp.test'], $key, ['config' => $config, 'digest_alg' => 'sha256']);

        return [openssl_csr_sign($csr, $ca[0], $ca[1], 30, ['config' => $config, 'digest_alg' => 'sha256'], 7), $key];
    });
    openssl_x509_export($leaf, $leafPem);
    openssl_x509_export($ca[0], $caPem);
    $keyPem = OpenSsl::privatePem($key);

    $this->post('/security/certificates/custom', ['name' => 'Bad order', 'cert_pem' => $caPem.$leafPem, 'key_pem' => $keyPem])->assertSessionHasErrors('cert_pem');
    $this->post('/security/certificates/custom', ['name' => 'Wrong key', 'cert_pem' => $leafPem, 'key_pem' => OpenSsl::privatePem($ca[1])])->assertSessionHasErrors('cert_pem');
    $this->post('/security/certificates/custom', ['name' => 'Junk', 'cert_pem' => 'nope', 'key_pem' => 'nope'])->assertSessionHasErrors('key_pem');
    $this->post('/security/certificates/custom', ['name' => 'DoH', 'cert_pem' => $leafPem.$caPem, 'key_pem' => $keyPem])->assertSessionHasNoErrors();

    $certificate = TlsCertificate::query()->sole();
    expect([$certificate->source->value, $certificate->status->value, $certificate->domains])->toBe(['custom', 'valid', ['doh.corp.test']])
        ->and($certificate->not_after->isFuture())->toBeTrue()
        ->and(Secrets::decrypt($certificate->private_key, 'tls:'.$certificate->id))->toBe($keyPem);

    $this->get('/security/certificates')->assertOk()->assertInertia(fn ($page) => $page->component('Nodes::TlsCertificates', false)->has('certificates', 1));
    $this->actingAs(userWithRole(Role::Operator))->get('/security/certificates')->assertForbidden();
});

it('exposes the gw_v1_tls_certificates contract columns', function () {
    $columns = collect(DB::select("SELECT column_name FROM information_schema.columns WHERE table_name = 'gw_v1_tls_certificates' ORDER BY ordinal_position"))->pluck('column_name')->all();

    expect($columns)->toBe(['cert_id', 'cluster_id', 'cert_pem', 'private_key', 'not_after']);
})->group('pgsql');

it('accepts certificates valid until a far-future date (validTo_time_t overflows)', function () {
    // Throwaway self-signed test pair, notAfter 4096-01-01 (openssl req -not_after 40960101000000Z).
    $cert = <<<'PEM'
-----BEGIN CERTIFICATE-----
MIIBoDCCAUegAwIBAgIUQ/dhqkpiPwiGj2nOzOflDGDy6zkwCgYIKoZIzj0EAwIw
GDEWMBQGA1UEAwwNZmFyLmNvcnAudGVzdDAgFw0yNjExMjAxMjU4MDNaGA80MDk2
MDEwMTAwMDAwMFowGDEWMBQGA1UEAwwNZmFyLmNvcnAudGVzdDBZMBMGByqGSM49
AgEGCCqGSM49AwEHA0IABK6gEeueT78kJRvRULuJBoecfHarh+qJ2WhzB7/fGJPT
YiyIyj8xT+DYuHgXl6D7xo0Z3QZtjRgwH8a8rl+tpBOjbTBrMB0GA1UdDgQWBBQa
6VoE2FkaxErC7xVhvcV1cJ7FTjAfBgNVHSMEGDAWgBQa6VoE2FkaxErC7xVhvcV1
cJ7FTjAPBgNVHRMBAf8EBTADAQH/MBgGA1UdEQQRMA+CDWZhci5jb3JwLnRlc3Qw
CgYIKoZIzj0EAwIDRwAwRAIgUldGHLK9Djp47wf6ch0nV9zonKJTD/YUE7ZAoi5b
sb4CIBZZACGYcNH4EZltj1O3HgOt6yJkP6Vedn54q68mLtZh
-----END CERTIFICATE-----
PEM;
    $key = <<<'PEM'
-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgNzdQQNdQM+jFnVSJ
viqD9OpCFBjq2+CatkUDMtzdw6ShRANCAASuoBHrnk+/JCUb0VC7iQaHnHx2q4fq
idlocwe/3xiT02IsiMo/MU/g2Lh4F5eg+8aNGd0GbY0YMB/GvK5fraQT
-----END PRIVATE KEY-----
PEM;

    $inspected = CertificateChain::inspect($cert, openssl_pkey_get_private($key) ?: throw new RuntimeException('key'));

    expect($inspected['not_after']->toIso8601ZuluString())->toBe('4096-01-01T00:00:00Z')
        ->and($inspected['domains'])->toBe(['far.corp.test']);
});

it('picks the certificate each transport of each node serves from its usage (C36)', function () {
    $edge = Cluster::query()->create(['name' => 'edge']);
    $inEdge = Node::query()->create(['name' => 'ns1.edge', 'cluster_id' => $edge->id, 'role' => 'secondary']);
    $loose = Node::query()->create(['name' => 'ns2.loose', 'role' => 'secondary']);
    $cert = fn (string $name, array $usage, int $days, ?string $cluster = null): TlsCertificate => TlsCertificate::query()->create([
        'name' => $name, 'domains' => [$name.'.corp.test'], 'source' => 'custom', 'status' => 'valid', 'cluster_id' => $cluster,
        'cert_pem' => 'pem', 'private_key' => 'key', 'not_after' => now()->addDays($days), 'usage' => $usage,
    ]);
    $cert('plain', [], 120);
    $dohOld = $cert('doh-old', ['doh'], 30);
    $dohNew = $cert('doh-new', ['doh'], 60);
    $dotGlobal = $cert('dot-global', ['dot'], 90);
    $edgeDot = $cert('edge', ['dot', 'xot'], 10, $edge->id);
    $tls = fn (Node $n): array => NodeConfig::query()->whereKey($n->id)->value('config')['tls_certificates'] ?? [];

    // Cluster beats global even when it expires first; latest expiry among equals; unmarked transports left out.
    expect($tls($inEdge))->toEqual(['dot' => $edgeDot->id, 'doh' => $dohNew->id, 'xot' => $edgeDot->id])
        ->and($tls($loose))->toEqual(['dot' => $dotGlobal->id, 'doh' => $dohNew->id]);

    $revision = NodeConfig::query()->whereKey($inEdge->id)->value('revision');
    $this->put("/security/certificates/{$dohNew->id}/usage", ['usage' => []])->assertSessionHasNoErrors();
    expect($tls($inEdge)['doh'])->toBe($dohOld->id)
        ->and(NodeConfig::query()->whereKey($inEdge->id)->value('revision'))->toBeGreaterThan($revision);
});
