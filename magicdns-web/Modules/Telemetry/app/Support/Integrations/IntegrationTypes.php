<?php

declare(strict_types=1);

namespace Modules\Telemetry\Support\Integrations;

use Illuminate\Http\Client\PendingRequest;
use Illuminate\Support\Facades\Http;
use InvalidArgumentException;
use Modules\Core\Models\PersonalAccessToken;
use Modules\Telemetry\Models\Integration;
use Modules\Telemetry\Support\Destinations;
use Modules\Telemetry\Support\Logs\LogExporter;
use Throwable;

/**
 * Integration types of the "Integrations & APIs" screen (docs/16 C29): the fields each one stores, which of them are
 * secret (write-only), and the connection test. Slack/Teams/Telegram/PagerDuty are notification channels and the
 * Syslog/SIEM card edits the log export of C38 (LogSettings); both live on their own screens.
 */
final class IntegrationTypes
{
    public const array TYPES = ['zabbix', 'grafana', 'prometheus', 'terraform', 'ansible', 'elasticsearch'];

    /** Types whose connection creates a scoped API token (decision 8-11). */
    public const array TOKEN_TYPES = ['terraform', 'ansible'];

    /** Abilities of the Terraform/Ansible token: zones, records and reads. */
    public const array TOKEN_ABILITIES = ['zones:read', 'zones:write', 'records:write', 'nodes:read', 'filtering:read', 'filtering:write'];

    /**
     * @return array<string, list<mixed>>
     */
    public static function rules(string $type): array
    {
        $url = ['required', 'url:http,https', 'max:500', Destinations::rule()];

        return match ($type) {
            'zabbix' => ['url' => $url, 'token' => ['nullable', 'string', 'max:500'], 'host_group' => ['nullable', 'string', 'max:120']],
            'grafana' => ['url' => $url, 'token' => ['nullable', 'string', 'max:500'], 'folder' => ['nullable', 'string', 'max:120'], 'annotations' => ['boolean'],
                'prometheus_url' => ['nullable', 'url:http,https', 'max:500']],
            'prometheus' => ['networks' => ['present', 'array', 'max:50'], 'networks.*' => ['string', 'max:64', 'regex:#^[0-9A-Fa-f:.]+(/\d{1,3})?$#'], 'labels' => ['nullable', 'array', 'max:20'], 'labels.*' => ['string', 'max:100']],
            'terraform', 'ansible' => ['block_zone_deletion' => ['required', 'boolean']],
            'elasticsearch' => ['url' => $url, 'api_key' => ['nullable', 'string', 'max:500'], 'index' => ['required', 'string', 'max:120', 'regex:/^[a-z0-9][a-z0-9_.-]*$/'],
                'streams' => ['present', 'array'], 'streams.*' => ['in:'.implode(',', LogExporter::STREAMS)]],
            default => abort(404),
        };
    }

    /**
     * @return list<string>
     */
    public static function secrets(string $type): array
    {
        return match ($type) {
            'zabbix', 'grafana', 'prometheus' => ['token'],
            'elasticsearch' => ['api_key'],
            default => [],
        };
    }

    /**
     * Connection test against the remote service; null = ok, else the reason.
     */
    public static function test(Integration $integration): ?string
    {
        $config = $integration->config;
        try {
            return match ($integration->type) {
                'zabbix' => self::zabbix($config),
                'grafana' => self::http($config['token'] ?? null, (string) $config['url'])->get(rtrim((string) $config['url'], '/').'/api/org')->successful() ? null : __('Grafana refused the token.'),
                'elasticsearch' => self::elasticsearch($config),
                'prometheus' => ($config['token'] ?? '') !== '' ? null : __('No scrape token.'),
                'terraform', 'ansible' => PersonalAccessToken::query()->whereKey($config['token_id'] ?? null)
                    ->where(fn ($q) => $q->whereNull('expires_at')->orWhere('expires_at', '>', now()))->exists() ? null : __('The API token was revoked or expired.'),
                default => null,
            };
        } catch (InvalidArgumentException $e) {
            return $e->getMessage(); // internal destination refused (Destinations::pin)
        } catch (Throwable $e) {
            // Transport messages may carry the URL; never the credentials (they go in headers).
            return __('Connection failed: :error', ['error' => class_basename($e)]);
        }
    }

    /**
     * Client for the remote service at $url, pinned to a public address unless internal destinations are allowed.
     */
    public static function http(?string $bearer, string $url): PendingRequest
    {
        $http = Destinations::pin(Http::timeout(10)->connectTimeout(5)->acceptJson()->withOptions(['allow_redirects' => false]), $url);

        return $bearer !== null && $bearer !== '' ? $http->withToken($bearer) : $http;
    }

    /**
     * @param  array<string, mixed>  $config
     */
    private static function zabbix(array $config): ?string
    {
        $url = rtrim((string) $config['url'], '/').'/api_jsonrpc.php';
        $call = fn (string $method, array $params) => self::http($config['token'] ?? null, $url)
            ->post($url, ['jsonrpc' => '2.0', 'method' => $method, 'params' => (object) $params, 'id' => 1])->json();
        $version = $call('apiinfo.version', []);
        if (! is_array($version) || ! isset($version['result'])) {
            return __('Not a Zabbix API.');
        }
        $hosts = $call('host.get', ['limit' => 1, 'output' => ['hostid']]);

        return is_array($hosts) && isset($hosts['result']) ? null : __('Zabbix refused the token: :error', ['error' => (string) ($hosts['error']['data'] ?? $hosts['error']['message'] ?? '?')]);
    }

    /**
     * @param  array<string, mixed>  $config
     */
    private static function elasticsearch(array $config): ?string
    {
        $http = Destinations::pin(Http::timeout(10)->connectTimeout(5)->acceptJson()->withOptions(['allow_redirects' => false]), (string) $config['url']);
        if (($config['api_key'] ?? '') !== '') {
            $http = $http->withHeaders(['Authorization' => 'ApiKey '.$config['api_key']]);
        }
        $response = $http->get(rtrim((string) $config['url'], '/').'/');

        return $response->successful() && isset($response->json()['version']['number']) ? null : __('Elasticsearch refused the request (HTTP :status).', ['status' => (string) $response->status()]);
    }
}
