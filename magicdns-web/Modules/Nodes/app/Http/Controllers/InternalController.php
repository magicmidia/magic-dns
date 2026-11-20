<?php

declare(strict_types=1);

namespace Modules\Nodes\Http\Controllers;

use Closure;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use Modules\Nodes\Actions\RecordHeartbeatAction;
use Modules\Nodes\Actions\RegisterNodeAction;
use Modules\Nodes\Actions\RenewNodeCertificateAction;
use Modules\Nodes\Models\Node;
use Modules\Nodes\Support\CertificateAuthority;

/**
 * Gateway → Control Plane endpoints (docs/07 §1). Authenticated by VerifyInternalSignature.
 */
final class InternalController
{
    public function gatewayCertificate(Request $request, CertificateAuthority $ca): JsonResponse
    {
        $data = $request->validate([
            'csr_pem' => ['required', 'string', 'max:16384'],
            'hostnames' => ['present', 'array', 'max:32'],
            'hostnames.*' => ['string', 'max:253', function (string $attribute, mixed $value, Closure $fail): void {
                if (! filter_var($value, FILTER_VALIDATE_IP) && preg_match(Node::NAME_PATTERN, (string) $value) !== 1) {
                    $fail(__('Invalid hostname.'));
                }
            }],
        ]);

        $names = array_values(array_unique([...$data['hostnames'], 'localhost', '127.0.0.1']));
        $ips = array_values(array_filter($names, fn (string $name): bool => filter_var($name, FILTER_VALIDATE_IP) !== false));

        // Server certificate (gateway and NATS): 365 days; node client certificates stay at 30.
        $certificate = $ca->signCsr(
            $data['csr_pem'], 'magic-dns-gateway', array_values(array_diff($names, $ips)), $ips, 365, ['serverAuth', 'clientAuth'],
        );

        return response()->json(['certificate_pem' => $certificate, 'ca_pem' => $ca->certificatePem()]);
    }

    public function register(Request $request, RegisterNodeAction $register, CertificateAuthority $ca): JsonResponse
    {
        $data = $request->validate([
            'token' => ['required', 'string', 'max:255'],
            'name' => ['required', 'string', 'max:100', 'regex:'.Node::NAME_PATTERN],
            'csr_pem' => ['required', 'string', 'max:16384'],
            'version' => ['required', 'string', 'max:50'],
        ]);

        ['node' => $node, 'certificate_pem' => $certificate] = $register->handle($data['token'], $data['name'], $data['csr_pem'], $data['version']);

        return response()->json([
            'node_id' => $node->id,
            'cluster_id' => $node->cluster_id,
            'certificate_pem' => $certificate,
            'ca_pem' => $ca->certificatePem(),
        ]);
    }

    public function renew(Node $node, Request $request, RenewNodeCertificateAction $renew, CertificateAuthority $ca): JsonResponse
    {
        $data = $request->validate(['csr_pem' => ['required', 'string', 'max:16384']]);

        return response()->json(['certificate_pem' => $renew->handle($node, $data['csr_pem']), 'ca_pem' => $ca->certificatePem()]);
    }

    public function heartbeat(Node $node, Request $request, RecordHeartbeatAction $heartbeat): JsonResponse
    {
        $data = $request->validate([
            'version' => ['required', 'string', 'max:50'],
            'uptime_seconds' => ['nullable', 'integer', 'min:0'],
            'zones' => ['present', 'array'],
            'zones.*.zone_id' => ['required', 'string', 'max:26'],
            'zones.*.serial' => ['required', 'integer', 'min:0'],
            // Optional: daemons without the recursive cache omit it (docs/07 §1).
            'cache' => ['nullable', 'array:recursion_enabled,entries,hits,misses', 'required_array_keys:recursion_enabled,entries,hits,misses'],
            'cache.recursion_enabled' => ['boolean'],
            'cache.entries' => ['integer', 'min:0'],
            'cache.hits' => ['integer', 'min:0'],
            'cache.misses' => ['integer', 'min:0'],
        ]);

        $cache = isset($data['cache']) ? [
            'recursion_enabled' => (bool) $data['cache']['recursion_enabled'],
            'entries' => (int) $data['cache']['entries'],
            'hits' => (int) $data['cache']['hits'],
            'misses' => (int) $data['cache']['misses'],
        ] : null;

        $node = $heartbeat->handle($node, $data['version'], array_values($data['zones']), $cache);

        return response()->json(['status' => $node->status->getValue(), 'cluster_id' => $node->cluster_id]);
    }
}
