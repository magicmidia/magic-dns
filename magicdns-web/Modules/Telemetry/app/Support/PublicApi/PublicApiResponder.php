<?php

declare(strict_types=1);

namespace Modules\Telemetry\Support\PublicApi;

use DOMDocument;
use DOMElement;
use Illuminate\Http\Request;
use Illuminate\Http\Response;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\DB;
use Modules\Telemetry\Models\PublicApi;
use Modules\Zones\Contracts\PublicZoneDirectory;

/**
 * Data and rendering of a query API (docs/16 C30), shared by the /public/v1 router and the test console. Read-only:
 * every source is a SELECT. Zones outside the API's classes (internal, reverse) are invisible.
 */
final readonly class PublicApiResponder
{
    private const int PER_PAGE = 50;

    public function __construct(private PublicZoneDirectory $zones) {}

    /**
     * @param  array<string, string>  $params  path parameters, in path order
     * @return array{0: int, 1: array<string, mixed>} status and payload
     */
    public function data(PublicApi $api, array $params, int $page = 1): array
    {
        $compute = fn (): array => $this->compute($api, array_values($params), max(1, $page));
        if ($api->cache_ttl === 0) {
            return $compute();
        }

        return Cache::remember('public-api:'.$api->id.':'.$api->updated_at?->getTimestamp().':'.md5(json_encode([$params, $page], JSON_THROW_ON_ERROR)), $api->cache_ttl, $compute);
    }

    /**
     * JSON by default; whois-style text or XML when the API offers it and the client asks (`?format=` or Accept).
     *
     * @param  array<string, mixed>  $payload
     */
    public static function render(PublicApi $api, Request $request, int $status, array $payload): Response
    {
        $wanted = strtolower((string) $request->query('format', ''));
        $accept = (string) $request->header('Accept', '');
        if ($api->format === 'json_text' && ($wanted === 'text' || ($wanted === '' && str_starts_with($accept, 'text/plain')))) {
            return response(self::text($payload), $status, ['Content-Type' => 'text/plain; charset=utf-8']);
        }
        if ($api->format === 'json_xml' && ($wanted === 'xml' || ($wanted === '' && preg_match('#^(application|text)/xml#', $accept) === 1))) {
            return response(self::xml($payload), $status, ['Content-Type' => 'application/xml; charset=utf-8']);
        }

        return response((string) json_encode($payload, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE), $status, ['Content-Type' => 'application/json']);
    }

    /**
     * @param  list<string>  $params
     * @return array{0: int, 1: array<string, mixed>}
     */
    private function compute(PublicApi $api, array $params, int $page): array
    {
        $classes = ['external', ...($api->include_internal ? ['internal'] : []), ...($api->include_reverse ? ['reverse'] : [])];
        $fields = array_flip($api->fields);

        if ($api->source === 'status') {
            // shortcut: reads Nodes' table directly (no Nodes read contract yet), like /metrics.
            $servers = DB::table('nodes')->orderBy('name')->get(['name', 'role', 'status', 'last_heartbeat_at'])
                ->map(fn (object $n): array => ['name' => $n->name, 'role' => $n->role, 'status' => $n->status, 'last_seen_at' => $n->last_heartbeat_at])->all();

            return [200, ['servers' => $servers, 'generated_at' => now()->toIso8601ZuluString()]];
        }

        if ($api->source === 'domains' && $params === []) {
            $list = $this->zones->list($classes, $page, self::PER_PAGE);

            return [200, ['data' => array_map(fn (array $z): array => ['domain' => rtrim($z['name'], '.'),
                ...(isset($fields['status']) ? ['status' => 'active'] : []),
                ...(isset($fields['dnssec']) ? ['dnssec' => $z['dnssec']] : []),
                ...(isset($fields['dates']) ? ['serial' => $z['serial'], 'updated_at' => $z['updated_at']] : []),
            ], $list['data']), 'page' => $page, 'per_page' => self::PER_PAGE, 'total' => $list['total']]];
        }

        $name = self::fqdn($params[0] ?? '');
        if ($name === null) {
            return [422, ['message' => __('Invalid domain name.')]];
        }

        if ($api->source === 'availability') {
            return [200, ['domain' => rtrim($name, '.'), 'available' => $this->zones->find($name, $classes) === null]];
        }

        if ($api->source === 'records') {
            $type = strtoupper($params[1] ?? '');
            if (preg_match('/^[A-Z0-9]{1,10}$/', $type) !== 1) {
                return [422, ['message' => __('Invalid record type.')]];
            }
            $found = $this->zones->lookup($name, $type, $classes);

            return $found === null
                ? [404, ['message' => __('No zone for this name.')]]
                : [200, ['name' => rtrim($name, '.'), 'type' => $type, 'zone' => rtrim($found['zone'], '.'), 'records' => $found['records']]];
        }

        $zone = $this->zones->find($name, $classes);
        if ($zone === null) {
            return [404, ['message' => __('Domain not found.')]];
        }

        return [200, ['domain' => rtrim($zone['name'], '.'),
            ...(isset($fields['status']) ? ['status' => 'active'] : []),
            ...(isset($fields['nameservers']) ? ['nameservers' => array_map(fn (string $ns): string => rtrim($ns, '.'), $zone['nameservers'])] : []),
            ...(isset($fields['dnssec']) ? ['dnssec' => ['signed' => $zone['dnssec'], 'ds' => $zone['ds']]] : []),
            ...(isset($fields['dates']) ? ['serial' => $zone['serial'], 'updated_at' => $zone['updated_at']] : []),
            ...(isset($fields['records']) ? ['records' => $zone['records']] : []),
            ...(isset($fields['contact']) ? ['contact' => $zone['contact']] : []),
        ]];
    }

    /**
     * Lowercase FQDN with a trailing dot, or null when not a host name.
     */
    private static function fqdn(string $value): ?string
    {
        $name = strtolower(rtrim(trim($value), '.'));

        return strlen($name) <= 253 && preg_match('/^(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9])?\.)*[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9])?$/', $name) === 1 ? $name.'.' : null;
    }

    /**
     * whois-style `key: value` lines; lists repeat the key, nested maps prefix it.
     *
     * @param  array<array-key, mixed>  $data
     */
    private static function text(array $data, string $prefix = ''): string
    {
        $out = '';
        foreach ($data as $key => $value) {
            $label = is_int($key) ? rtrim($prefix, '.') : $prefix.$key;
            $out .= match (true) {
                is_array($value) && array_is_list($value) && $value !== [] && ! is_array($value[0]) => implode('', array_map(fn ($v): string => sprintf("%s: %s\n", $label, self::scalar($v)), $value)),
                is_array($value) => self::text($value, $label.'.'),
                default => sprintf("%s: %s\n", $label, self::scalar($value)),
            };
        }

        return $out;
    }

    /**
     * @param  array<array-key, mixed>  $data
     */
    private static function xml(array $data): string
    {
        $doc = new DOMDocument('1.0', 'UTF-8');
        $add = function (DOMElement $parent, array $values) use (&$add, $doc): void {
            foreach ($values as $key => $value) {
                $element = $parent->appendChild($doc->createElement(is_int($key) ? 'item' : (preg_replace('/[^A-Za-z0-9_-]/', '_', (string) $key) ?: 'item')));
                is_array($value) ? $add($element, $value) : $element->appendChild($doc->createTextNode(self::scalar($value)));
            }
        };
        $add($doc->appendChild($doc->createElement('response')), $data);

        return (string) $doc->saveXML();
    }

    private static function scalar(mixed $value): string
    {
        return match (true) {
            is_bool($value) => $value ? 'true' : 'false',
            $value === null => '',
            default => (string) $value,
        };
    }
}
