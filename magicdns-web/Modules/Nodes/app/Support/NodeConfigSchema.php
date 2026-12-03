<?php

declare(strict_types=1);

namespace Modules\Nodes\Support;

use Closure;
use Illuminate\Support\Facades\Validator;
use Illuminate\Validation\ValidationException;
use Modules\Filtering\Support\IpNetwork;
use Modules\Nodes\Models\NamedAcl;

/**
 * Sections of NodeConfig (proto sync.proto P3, docs/16 §2.1) with the ranges of the proto comments. A section is sent
 * whole (it replaces the TOML section on the node), so every field is required.
 */
final class NodeConfigSchema
{
    public const array SECTIONS = ['acl', 'rrl', 'recursion', 'listen', 'hardening', 'edns', 'logging', 'transfer'];

    /** CIDR lists that accept `acl:<name>` (expanded by ResolveNodeConfigAction). */
    public const array CIDR_LISTS = [
        'acl' => ['allow', 'deny'],
        'rrl' => ['exempt'],
        'recursion' => ['allow'],
        'listen' => ['doh_trusted_proxies'],
    ];

    /**
     * Validated section (only the known keys, normalized types).
     *
     * @return array<string, mixed>
     *
     * @throws ValidationException
     */
    public static function validate(string $section, mixed $config): array
    {
        $validator = Validator::make(is_array($config) ? $config : [], self::rules($section));
        /** @var array<string, mixed> $data */
        $data = $validator->validate();

        return self::normalize($section, $data);
    }

    /**
     * @return array<string, mixed>
     */
    private static function rules(string $section): array
    {
        $bool = ['required', 'boolean'];
        $int = fn (int $min, int $max): array => ['required', 'integer', "between:{$min},{$max}"];
        $cidrs = ['present', 'array', 'max:500'];
        $cidr = ['string', 'max:100', self::cidrOrAcl()];
        $endpoints = ['present', 'array', 'max:16'];
        $endpoint = ['string', 'max:64', self::endpoint()];

        return match ($section) {
            'acl' => ['allow' => $cidrs, 'allow.*' => $cidr, 'deny' => $cidrs, 'deny.*' => $cidr],
            'rrl' => [
                'enabled' => $bool, 'responses_per_second' => $int(0, 1_000_000), 'errors_per_second' => $int(0, 1_000_000),
                'window_secs' => $int(1, 3600), 'slip' => $int(0, 10), 'v4_prefix' => $int(8, 32), 'v6_prefix' => $int(16, 128),
                'exempt' => $cidrs, 'exempt.*' => $cidr, 'log_only' => $bool,
            ],
            'recursion' => [
                'enabled' => $bool, 'allow' => $cidrs, 'allow.*' => $cidr,
                'mode' => ['required', 'in:recursive,forward_first,forward_only'],
                'upstreams' => ['present', 'array', 'max:32'],
                'upstreams.*.target' => ['required', 'string', 'max:255', 'regex:#^((tls|https|quic|h3)://)?[^\s/][^\s]*$#i'],
                'upstreams.*.spki_pin' => ['nullable', 'string', 'regex:#^[A-Za-z0-9+/]{43}=$#'],
                'strict_tls' => $bool, 'cache_entries' => $int(0, 100_000_000), 'cache_min_ttl' => $int(0, 86400),
                // Optional (unlike the rest): sections saved before it existed stay valid; absent = 0 (entries only).
                'cache_max_mb' => ['sometimes', 'integer', 'between:0,1048576'],
                'cache_max_ttl' => $int(0, 604800), 'negative_ttl_max' => $int(0, 86400), 'serve_stale' => $bool,
                'serve_stale_secs' => $int(0, 604800), 'prefetch' => $bool, 'prefetch_percent' => $int(50, 99),
                'dnssec_validation' => $bool, 'negative_trust_anchors' => ['present', 'array', 'max:500'],
                'negative_trust_anchors.*' => ['string', 'max:253', 'regex:/^([a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?\.)*[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?\.?$/i'],
                'qname_minimization' => $bool, 'aggressive_nsec' => $bool, 'case_randomization' => $bool,
                'max_inflight_per_client' => $int(0, 100_000),
                'dns64_prefix' => ['present', 'nullable', 'string', 'max:64', self::dns64()],
                'rebinding_protection' => $bool, 'address_family' => ['required', 'in:auto,ipv4,ipv6'],
            ],
            'listen' => [
                'dot' => $endpoints, 'dot.*' => $endpoint, 'doh' => $endpoints, 'doh.*' => $endpoint, 'doq' => $endpoints, 'doq.*' => $endpoint,
                'doh_path' => ['required', 'string', 'max:100', 'regex:#^/[A-Za-z0-9._~/-]*$#'],
                'doh_http3' => $bool, 'tls_min_version' => ['required', 'in:1.2,1.3'], 'tcp_idle_secs' => $int(0, 3600),
                'edns_padding' => $bool, 'tls_session_resumption' => $bool, 'doq_zero_rtt' => $bool,
                'doh_trusted_proxies' => $cidrs, 'doh_trusted_proxies.*' => $cidr,
                'xot' => $bool, 'xot_mutual_tls' => $bool, 'ddr' => $bool,
            ],
            'hardening' => [
                'hide_version' => $bool, 'minimal_responses' => $bool, 'refuse_any' => $bool,
                'require_tsig_for_transfer' => $bool, 'max_tcp_connections' => $int(1, 1_000_000),
            ],
            'edns' => [
                'udp_payload_size' => $int(512, 4096), 'nsid' => ['present', 'nullable', 'string', 'max:128'],
                'cookies' => $bool, 'extended_errors' => $bool, 'client_subnet' => $bool,
            ],
            'logging' => [
                'query_log_level' => ['required', 'in:all,errors_and_blocks,off'], 'sample_percent' => $int(1, 100),
                'ignore_monitoring' => $bool, 'log_dnssec_failures' => $bool,
                'system_log_level' => ['required', 'in:debug,info,notice,warn,error'], 'anonymize_ip' => $bool,
            ],
            'transfer' => [
                'ixfr' => $bool, 'max_concurrent' => $int(1, 1000), 'timeout_secs' => $int(1, 3600),
                'soa_check_secs' => $int(1, 86400), 'weekly_full_axfr' => $bool,
                // docs/16 C31 "NOTIFY automático": after a zone change, notify the zone's also_notify plus these.
                'notify' => $bool, 'also_notify' => $endpoints, 'also_notify.*' => ['string', 'max:64', self::notifyTarget()],
            ],
            default => throw ValidationException::withMessages(['section' => __('Unknown section.')]),
        };
    }

    /**
     * Booleans and integers as such (form posts send strings), lists re-indexed, null text as ''.
     *
     * @param  array<string, mixed>  $data
     * @return array<string, mixed>
     */
    private static function normalize(string $section, array $data): array
    {
        $rules = self::rules($section);
        $out = [];
        foreach ($rules as $key => $rule) {
            if (str_contains($key, '.')) {
                continue;
            }
            $value = $data[$key] ?? null;
            $out[$key] = match (true) {
                in_array('boolean', $rule, true) => filter_var($value, FILTER_VALIDATE_BOOLEAN),
                in_array('integer', $rule, true) => (int) $value,
                in_array('array', $rule, true) => $key === 'upstreams'
                    ? array_values(array_map(fn (array $u): array => ['target' => (string) $u['target'], 'spki_pin' => (string) ($u['spki_pin'] ?? '')], (array) $value))
                    : array_values(array_map('strval', (array) $value)),
                default => (string) ($value ?? ''),
            };
        }

        return $out;
    }

    public static function cidrOrAcl(): Closure
    {
        return function (string $attribute, mixed $value, Closure $fail): void {
            $value = (string) $value;
            if (str_starts_with($value, 'acl:')) {
                if (! NamedAcl::query()->where('name', substr($value, 4))->exists()) {
                    $fail(__('Unknown named ACL :name.', ['name' => substr($value, 4)]));
                }

                return;
            }
            if (IpNetwork::normalize($value, 4) === null && IpNetwork::normalize($value, 6) === null) {
                $fail(__('Use an IPv4/IPv6 address or CIDR, or acl:<name>.'));
            }
        };
    }

    /** Listen address `ip:port` / `[ipv6]:port`. */
    public static function endpoint(): Closure
    {
        return function (string $attribute, mixed $value, Closure $fail): void {
            $ok = preg_match('/^(?:\[([0-9a-fA-F:.]+)\]|([0-9.]+)):(\d{1,5})$/', (string) $value, $m) === 1
                && filter_var($m[1] !== '' ? $m[1] : $m[2], FILTER_VALIDATE_IP) !== false
                && (int) $m[3] >= 1 && (int) $m[3] <= 65535;
            if (! $ok) {
                $fail(__('Use ip:port or [ipv6]:port.'));
            }
        };
    }

    /** NOTIFY target: `ip`, `ip:port` or `[ipv6]:port` (port 53 when absent, as zones' also_notify). */
    public static function notifyTarget(): Closure
    {
        $endpoint = self::endpoint();

        return function (string $attribute, mixed $value, Closure $fail) use ($endpoint): void {
            if (filter_var((string) $value, FILTER_VALIDATE_IP) === false) {
                $endpoint($attribute, $value, $fail);
            }
        };
    }

    /** DNS64 prefix: an IPv6 /96 (empty = off). */
    private static function dns64(): Closure
    {
        return function (string $attribute, mixed $value, Closure $fail): void {
            $value = (string) $value;
            if ($value === '') {
                return;
            }
            $network = IpNetwork::normalize(str_contains($value, '/') ? $value : $value.'/96', 6);
            if ($network === null || ! str_ends_with($network, '/96')) {
                $fail(__('Use an IPv6 /96 prefix.'));
            }
        };
    }
}
