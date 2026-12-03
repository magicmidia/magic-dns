<?php

declare(strict_types=1);

namespace Modules\Nodes\Actions;

use DomainException;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Log;
use Illuminate\Support\Sleep;
use InvalidArgumentException;
use Modules\Core\Support\OpenSsl;
use Modules\Core\Support\Secrets;
use Modules\Nodes\Enums\TlsCertificateStatus;
use Modules\Nodes\Models\AcmeAccount;
use Modules\Nodes\Models\TlsCertificate;
use Modules\Nodes\Settings\AcmeSettings;
use Modules\Nodes\Support\Acme\AcmeClient;
use Modules\Nodes\Support\Acme\AcmeException;
use Modules\Nodes\Support\CertificateChain;
use Modules\Zones\Contracts\ChallengeRecords;
use OpenSSLAsymmetricKey;
use Throwable;

/**
 * ACME issuance/renewal with DNS-01 in our own native zones (docs/12 §5): order → TXT `_acme-challenge` published and
 * propagated to the nodes (node_zone_sync reaches the serial, or the timeout passes) → challenges answered →
 * finalize with a fresh P-256 key → chain stored. TXT records are always cleaned up. The previous certificate keeps
 * being served until the new one is saved.
 */
final readonly class IssueAcmeCertificateAction
{
    public function __construct(private ChallengeRecords $challenges) {}

    public function handle(TlsCertificate $certificate): TlsCertificate
    {
        $client = $this->client();
        ['url' => $orderUrl, 'order' => $order] = $client->newOrder($certificate->domains);
        $published = [];

        try {
            $pending = [];
            foreach ((array) ($order['authorizations'] ?? []) as $authzUrl) {
                $authz = $client->fetch((string) $authzUrl);
                if (($authz['status'] ?? null) === 'valid') {
                    continue;
                }
                $challenge = collect((array) ($authz['challenges'] ?? []))->firstWhere('type', 'dns-01')
                    ?? throw new AcmeException(__('The CA offered no DNS-01 challenge.'));
                $domain = (string) ($authz['identifier']['value'] ?? '');
                $value = $client->dnsTxtValue((string) $challenge['token']);

                try {
                    $revision = $this->challenges->put($domain, $value);
                } catch (DomainException $e) {
                    throw new AcmeException($e->getMessage());
                }
                $published[] = [$domain, $value];
                $pending[] = ['authz' => (string) $authzUrl, 'challenge' => (string) $challenge['url'], ...$revision];
            }

            foreach ($pending as $p) {
                $this->waitForNodes($p['zone_id'], $p['serial']);
            }
            foreach ($pending as $p) {
                $client->respond($p['challenge']);
            }
            foreach ($pending as $p) {
                $this->poll($client, $p['authz'], 'Authorization');
            }

            $key = OpenSsl::newP256Key();
            $order = $client->finalize((string) $order['finalize'], $this->csr($certificate->domains, $key));
            if (($order['status'] ?? null) !== 'valid') {
                $order = $this->poll($client, $orderUrl, 'Order');
            }
            $chainPem = $client->downloadCertificate((string) ($order['certificate'] ?? ''));
        } finally {
            foreach ($published as [$domain, $value]) {
                try {
                    $this->challenges->remove($domain, $value);
                } catch (Throwable $e) {
                    Log::warning('ACME TXT cleanup failed', ['domain' => $domain, 'error' => $e->getMessage()]);
                }
            }
        }

        try {
            $chain = CertificateChain::inspect($chainPem, $key);
        } catch (InvalidArgumentException $e) {
            throw new AcmeException(__('The CA returned an unusable certificate: :error', ['error' => $e->getMessage()]));
        }

        $certificate->fill([
            'cert_pem' => $chain['chain'],
            'private_key' => Secrets::encrypt(OpenSsl::privatePem($key), 'tls:'.$certificate->id),
            'not_after' => $chain['not_after'],
            'status' => TlsCertificateStatus::Valid,
            'last_error' => null,
        ])->save();

        return $certificate;
    }

    private function client(): AcmeClient
    {
        $directory = app(AcmeSettings::class)->directory_url;
        $account = AcmeAccount::query()->firstOrCreate(['directory_url' => $directory], ['private_key' => OpenSsl::privatePem(OpenSsl::newP256Key())]);
        $key = openssl_pkey_get_private($account->private_key) ?: throw new AcmeException('Unreadable ACME account key.');
        $client = new AcmeClient($directory, $key, $account->kid);

        if ($account->kid === null) {
            $account->fill(['kid' => $client->register(app(AcmeSettings::class)->contact_email ?: null)])->save();
        }

        return $client;
    }

    /**
     * Every node holding the zone reports at least $serial, or the propagation timeout passes (the CA then decides).
     */
    private function waitForNodes(string $zoneId, int $serial): void
    {
        $interval = max(1, (int) config('nodes.acme.poll_interval'));
        $attempts = (int) ceil(max(0, (int) config('nodes.acme.propagation_timeout')) / $interval);

        for ($i = 0; $i < $attempts; $i++) {
            $rows = DB::table('node_zone_sync')->where('zone_id', $zoneId);
            if ((clone $rows)->exists() && ! $rows->where('synced_serial', '<', $serial)->exists()) {
                return;
            }
            Sleep::for($interval)->seconds();
        }
    }

    /**
     * Polls an authorization or order until `valid`.
     *
     * @return array<string, mixed>
     */
    private function poll(AcmeClient $client, string $url, string $what): array
    {
        $attempts = max(1, (int) config('nodes.acme.poll_attempts'));
        for ($i = 0; $i < $attempts; $i++) {
            $body = $client->fetch($url);
            $status = $body['status'] ?? null;
            if ($status === 'valid') {
                return $body;
            }
            if ($status === 'invalid') {
                $error = collect((array) ($body['challenges'] ?? []))->pluck('error')->filter()->first() ?? ($body['error'] ?? []);
                throw AcmeException::fromProblem($what.' invalid', (array) $error, 400);
            }
            Sleep::for(max(1, (int) config('nodes.acme.poll_interval')))->seconds();
        }

        throw new AcmeException(__(':what still pending after :n attempts.', ['what' => $what, 'n' => $attempts]));
    }

    /**
     * DER CSR with every domain in subjectAltName.
     *
     * @param  list<string>  $domains
     */
    private function csr(array $domains, OpenSSLAsymmetricKey $key): string
    {
        $san = implode(',', array_map(fn (string $d): string => 'DNS:'.$d, $domains));

        return OpenSsl::withConfig(function (string $config) use ($domains, $key): string {
            $csr = openssl_csr_new(['commonName' => $domains[0]], $key, ['config' => $config, 'digest_alg' => 'sha256', 'req_extensions' => 'san']);
            if ($csr === false || $csr === true || ! openssl_csr_export($csr, $pem)) {
                throw new AcmeException('Could not build the CSR: '.openssl_error_string());
            }

            return OpenSsl::pemToDer((string) $pem);
        }, "[san]\nsubjectAltName={$san}\n");
    }
}
