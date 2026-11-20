<?php

declare(strict_types=1);

namespace Modules\Nodes\Support\Acme;

use Illuminate\Http\Client\Response;
use Illuminate\Support\Facades\Http;
use Modules\Core\Support\OpenSsl;
use OpenSSLAsymmetricKey;

/**
 * Minimal RFC 8555 client: ES256 JWS over Laravel Http, nonces from Replay-Nonce (one badNonce retry per request).
 */
final class AcmeClient
{
    private const TIMEOUT = 30;

    /** @var array<string, mixed>|null */
    private ?array $directory = null;

    private ?string $nonce = null;

    public function __construct(
        private readonly string $directoryUrl,
        private readonly OpenSSLAsymmetricKey $accountKey,
        private ?string $kid = null,
    ) {}

    /**
     * newAccount (idempotent: an existing account for this key answers 200 with the same URL).
     *
     * @return string the account URL (`kid`)
     */
    public function register(?string $email): string
    {
        $payload = ['termsOfServiceAgreed' => true, ...($email ? ['contact' => ['mailto:'.$email]] : [])];
        $response = $this->post($this->endpoint('newAccount'), $payload, 'Account registration');
        $this->kid = (string) $response->header('Location') ?: throw new AcmeException('Account registration: no account URL returned.');

        return $this->kid;
    }

    /**
     * @param  list<string>  $domains
     * @return array{url: string, order: array<string, mixed>}
     */
    public function newOrder(array $domains): array
    {
        $response = $this->post($this->endpoint('newOrder'), [
            'identifiers' => array_map(fn (string $d): array => ['type' => 'dns', 'value' => $d], $domains),
        ], 'New order');

        return ['url' => (string) $response->header('Location'), 'order' => (array) $response->json()];
    }

    /**
     * POST-as-GET of an order, authorization or challenge.
     *
     * @return array<string, mixed>
     */
    public function fetch(string $url): array
    {
        return (array) $this->post($url, null, 'Fetch')->json();
    }

    /**
     * Tells the CA the challenge is ready.
     *
     * @return array<string, mixed>
     */
    public function respond(string $challengeUrl): array
    {
        return (array) $this->post($challengeUrl, (object) [], 'Challenge')->json();
    }

    /**
     * @return array<string, mixed> the order
     */
    public function finalize(string $finalizeUrl, string $csrDer): array
    {
        return (array) $this->post($finalizeUrl, ['csr' => self::b64url($csrDer)], 'Finalize')->json();
    }

    public function downloadCertificate(string $url): string
    {
        return $this->post($url, null, 'Certificate download', ['Accept' => 'application/pem-certificate-chain'])->body();
    }

    /**
     * DNS-01 TXT value: base64url(SHA-256(token "." thumbprint)) (RFC 8555 §8.4).
     */
    public function dnsTxtValue(string $token): string
    {
        return self::b64url(hash('sha256', $token.'.'.$this->thumbprint(), true));
    }

    /**
     * @return array{crv: string, kty: string, x: string, y: string} members in lexicographic order (RFC 7638)
     */
    public function jwk(): array
    {
        $point = OpenSsl::p256Point($this->accountKey);

        return ['crv' => 'P-256', 'kty' => 'EC', 'x' => self::b64url(substr($point, 0, 32)), 'y' => self::b64url(substr($point, 32))];
    }

    public function thumbprint(): string
    {
        return self::b64url(hash('sha256', (string) json_encode($this->jwk(), JSON_UNESCAPED_SLASHES), true));
    }

    public static function b64url(string $bytes): string
    {
        return rtrim(strtr(base64_encode($bytes), '+/', '-_'), '=');
    }

    /**
     * @param  array<string, mixed>|object|null  $payload  null = POST-as-GET (empty payload)
     * @param  array<string, string>  $headers
     */
    private function post(string $url, array|object|null $payload, string $what, array $headers = [], bool $retried = false): Response
    {
        $protected = ['alg' => 'ES256', 'nonce' => $this->nonce(), 'url' => $url, ...($this->kid === null ? ['jwk' => $this->jwk()] : ['kid' => $this->kid])];
        $body = $this->sign($protected, $payload === null ? '' : self::b64url((string) json_encode($payload, JSON_UNESCAPED_SLASHES)));

        $response = Http::timeout(self::TIMEOUT)->withHeaders($headers)->withBody($body, 'application/jose+json')->post($url);
        $this->nonce = $response->header('Replay-Nonce') ?: null;

        if ($response->failed()) {
            $problem = (array) $response->json();
            if (! $retried && ($problem['type'] ?? null) === 'urn:ietf:params:acme:error:badNonce') {
                return $this->post($url, $payload, $what, $headers, true);
            }

            throw AcmeException::fromProblem($what, $problem, $response->status());
        }

        return $response;
    }

    /**
     * Flattened JWS JSON serialization.
     *
     * @param  array<string, mixed>  $protected
     */
    private function sign(array $protected, string $payload): string
    {
        $header = self::b64url((string) json_encode($protected, JSON_UNESCAPED_SLASHES));
        if (! openssl_sign($header.'.'.$payload, $der, $this->accountKey, OPENSSL_ALGO_SHA256)) {
            throw new AcmeException('Could not sign the ACME request.');
        }

        return (string) json_encode([
            'protected' => $header,
            'payload' => $payload,
            'signature' => self::b64url(OpenSsl::ecdsaDerToRaw((string) $der)),
        ], JSON_UNESCAPED_SLASHES);
    }

    private function nonce(): string
    {
        if ($this->nonce === null) {
            $response = Http::timeout(self::TIMEOUT)->head($this->endpoint('newNonce'));
            $this->nonce = $response->header('Replay-Nonce') ?: throw new AcmeException('The ACME server returned no nonce.');
        }

        return $this->nonce;
    }

    private function endpoint(string $name): string
    {
        if ($this->directory === null) {
            $response = Http::timeout(self::TIMEOUT)->get($this->directoryUrl);
            if ($response->failed()) {
                throw new AcmeException("ACME directory {$this->directoryUrl}: HTTP {$response->status()}");
            }
            $this->directory = (array) $response->json();
        }

        $url = $this->directory[$name] ?? null;

        return is_string($url) ? $url : throw new AcmeException("ACME directory has no {$name}.");
    }
}
