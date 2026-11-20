<?php

declare(strict_types=1);

namespace Modules\Nodes\Actions;

use Illuminate\Support\Str;
use Illuminate\Validation\ValidationException;
use InvalidArgumentException;
use Modules\Core\Support\OpenSsl;
use Modules\Core\Support\Secrets;
use Modules\Nodes\Enums\TlsCertificateSource;
use Modules\Nodes\Enums\TlsCertificateStatus;
use Modules\Nodes\Models\TlsCertificate;
use Modules\Nodes\Support\CertificateChain;

/**
 * Custom certificate (docs/12 §5): validated chain + matching key; names and expiry come from the leaf.
 */
final class UploadTlsCertificateAction
{
    public function handle(string $name, ?string $clusterId, string $certPem, string $keyPem): TlsCertificate
    {
        $key = openssl_pkey_get_private($keyPem);
        if ($key === false) {
            throw ValidationException::withMessages(['key_pem' => __('Invalid PEM private key (encrypted keys are not supported).')]);
        }

        try {
            $chain = CertificateChain::inspect($certPem, $key);
        } catch (InvalidArgumentException $e) {
            throw ValidationException::withMessages(['cert_pem' => $e->getMessage()]);
        }

        $id = strtolower((string) Str::ulid());

        return TlsCertificate::query()->create([
            'id' => $id,
            'name' => $name,
            'domains' => $chain['domains'],
            'source' => TlsCertificateSource::Custom,
            'cluster_id' => $clusterId,
            'cert_pem' => $chain['chain'],
            'private_key' => Secrets::encrypt(OpenSsl::privatePem($key), 'tls:'.$id),
            'not_after' => $chain['not_after'],
            'status' => TlsCertificateStatus::Valid,
        ]);
    }
}
