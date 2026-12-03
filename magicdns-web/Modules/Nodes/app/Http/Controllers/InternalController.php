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
            // docs/16 §2.7 (P6/P3): optional, older daemons omit them.
            'metrics' => ['nullable', 'array'],
            'metrics.*' => ['nullable', 'max:64'],
            // docs/16 C36: per-upstream smoothed RTT and health (NodeMetrics.upstreams).
            'metrics.upstreams' => ['sometimes', 'array', 'max:32'],
            'metrics.upstreams.*.target' => ['required', 'string', 'max:255'],
            'metrics.upstreams.*.protocol' => ['present', 'nullable', 'string', 'max:8'],
            'metrics.upstreams.*.rtt_us' => ['required', 'integer', 'min:0'],
            'metrics.upstreams.*.healthy' => ['required', 'boolean'],
            'alerts' => ['sometimes', 'array', 'max:100'],
            'alerts.*.kind' => ['required', 'string', 'max:40'],
            'alerts.*.severity' => ['required', 'string', 'in:info,warn,crit'],
            'alerts.*.subject' => ['present', 'nullable', 'string', 'max:255'],
            'alerts.*.message' => ['present', 'nullable', 'string', 'max:1000'],
            'alerts.*.since_unix' => ['nullable', 'integer', 'min:0'],
            'config_revision' => ['sometimes', 'integer', 'min:0'],
            'filter_revision' => ['sometimes', 'integer', 'min:0'],
            'filter_warnings' => ['sometimes', 'array', 'max:20'],
            'filter_warnings.*' => ['string', 'max:500'],
        ]);

        $cache = isset($data['cache']) ? [
            'recursion_enabled' => (bool) $data['cache']['recursion_enabled'],
            'entries' => (int) $data['cache']['entries'],
            'hits' => (int) $data['cache']['hits'],
            'misses' => (int) $data['cache']['misses'],
        ] : null;

        $extra = [];
        if (isset($data['metrics'])) {
            // Numbers only (NodeMetrics) plus the IO backend name; anything else is dropped.
            $extra['metrics'] = array_filter($data['metrics'], fn (mixed $v, string|int $k): bool => is_int($v) || is_float($v) || ($k === 'io_backend' && is_string($v)), ARRAY_FILTER_USE_BOTH);
            if (isset($data['metrics']['upstreams'])) {
                $extra['metrics']['upstreams'] = array_values(array_map(fn (array $u): array => [
                    'target' => (string) $u['target'], 'protocol' => (string) ($u['protocol'] ?? ''),
                    'rtt_us' => (int) $u['rtt_us'], 'healthy' => (bool) $u['healthy'],
                ], $data['metrics']['upstreams']));
            }
        }
        if (array_key_exists('alerts', $data)) {
            $extra['alerts'] = array_values(array_map(fn (array $a): array => [
                'kind' => (string) $a['kind'], 'severity' => (string) $a['severity'], 'subject' => (string) ($a['subject'] ?? ''),
                'message' => (string) ($a['message'] ?? ''), 'since_unix' => (int) ($a['since_unix'] ?? 0),
            ], $data['alerts']));
        }
        foreach (['config_revision', 'filter_revision'] as $key) {
            if (array_key_exists($key, $data)) {
                $extra[$key] = (int) $data[$key];
            }
        }
        if (array_key_exists('filter_warnings', $data)) {
            $extra['filter_warnings'] = array_values(array_map('strval', $data['filter_warnings']));
        }

        $node = $heartbeat->handle($node, $data['version'], array_values($data['zones']), $cache, $extra);

        return response()->json(['status' => $node->status->getValue(), 'cluster_id' => $node->cluster_id]);
    }
}
