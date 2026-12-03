<?php

declare(strict_types=1);

namespace Modules\Telemetry\Http\Controllers;

use App\Models\User;
use Illuminate\Http\RedirectResponse;
use Illuminate\Http\Request;
use Illuminate\Support\Arr;
use Illuminate\Support\Str;
use Inertia\Inertia;
use Inertia\Response;
use Modules\Core\Actions\CreateApiTokenAction;
use Modules\Core\Enums\ApiAbility;
use Modules\Core\Models\PersonalAccessToken;
use Modules\Core\Settings\LogSettings;
use Modules\Telemetry\Models\Integration;
use Modules\Telemetry\Models\NotificationChannel;
use Modules\Telemetry\Settings\TelemetrySettings;
use Modules\Telemetry\Support\Integrations\IntegrationSync;
use Modules\Telemetry\Support\Integrations\IntegrationTypes;
use Modules\Zones\Contracts\ZoneDeletion;

/**
 * Integrations tab of "Integrations & APIs" (M-INTEG, docs/16 C29): list, connect/edit, test, disconnect. Secrets
 * are write-only; tokens (Prometheus scrape, Terraform/Ansible API) are flashed once with their config snippet.
 */
final class IntegrationController
{
    public function index(LogSettings $logs, TelemetrySettings $telemetry): Response
    {
        $rows = Integration::query()->get()->keyBy('type');

        return Inertia::render('Telemetry::Integrations', [
            'integrations' => collect(IntegrationTypes::TYPES)->map(function (string $type) use ($rows): array {
                $integration = $rows->get($type);
                $secrets = IntegrationTypes::secrets($type);

                return [
                    'type' => $type,
                    'connected' => $integration !== null,
                    'enabled' => (bool) $integration?->enabled,
                    'config' => $integration === null ? null : Arr::except($integration->config, [...$secrets, 'token_id']),
                    'secrets_set' => $integration === null ? [] : array_values(array_intersect(array_keys(array_filter($integration->config)), $secrets)),
                    'last_sync_at' => $integration?->last_sync_at?->toIso8601ZuluString(),
                    'last_error' => $integration?->last_error,
                    'pending_deletions' => $integration->info['pending_deletions'] ?? [],
                ];
            })->values(),
            // Cards backed by other screens: notification channels (Alerting) and the log export (Settings › Logs).
            'channels' => NotificationChannel::query()->get(['type', 'enabled'])->groupBy(fn (NotificationChannel $c): string => $c->type->value)
                ->map(fn ($group): array => ['count' => $group->count(), 'enabled' => $group->where('enabled', true)->count()]),
            'syslog' => ['enabled' => $logs->export_enabled, 'destination' => $logs->export_destination, 'format' => $logs->export_format, 'streams' => $logs->export_streams],
            'projects' => ['terraform' => 'integrations/terraform-provider-magicdns', 'ansible' => 'integrations/ansible-collection'],
            'metricsUrl' => url('/metrics'),
            'allowInternalDestinations' => $telemetry->allow_internal_destinations,
        ]);
    }

    public function update(Request $request, string $type, CreateApiTokenAction $tokens): RedirectResponse
    {
        abort_unless(in_array($type, IntegrationTypes::TYPES, true), 404);
        $data = $request->validate([...IntegrationTypes::rules($type), 'enabled' => ['sometimes', 'boolean']]);
        $integration = Integration::ofType($type) ?? new Integration(['type' => $type, 'config' => []]);
        $stored = $integration->config ?? [];
        $config = Arr::except($data, ['enabled']);
        // Write-only secrets: empty keeps the stored one.
        foreach (IntegrationTypes::secrets($type) as $secret) {
            $config[$secret] = ($config[$secret] ?? '') !== '' ? $config[$secret] : ($stored[$secret] ?? '');
        }

        $flash = null;
        if ($type === 'prometheus' && ($config['token'] ?? '') === '') {
            $config['token'] = Str::random(48);
            $flash = ['token' => $config['token'], 'snippet' => self::snippet($type, $config['token'])];
        }
        if (in_array($type, IntegrationTypes::TOKEN_TYPES, true)) {
            $config['token_id'] = $stored['token_id'] ?? null;
            if ($config['token_id'] === null) {
                /** @var User $user */
                $user = $request->user();
                $token = $tokens->handle($user, ['name' => ucfirst($type), 'abilities' => array_values(array_intersect(IntegrationTypes::TOKEN_ABILITIES, ApiAbility::grantableTo($user)))]);
                $config['token_id'] = (string) $token->accessToken->getKey();
                $flash = ['token' => $token->plainTextToken, 'snippet' => self::snippet($type, $token->plainTextToken)];
            }
        }

        $integration->fill(['config' => $config, 'enabled' => (bool) ($data['enabled'] ?? true), 'last_error' => null])->save();
        if ($flash !== null) {
            Inertia::flash('integration', ['type' => $type, ...$flash]);
        }
        // Grafana is provisioned on connect/edit (data source + dashboard).
        $error = $type === 'grafana' && $integration->enabled ? IntegrationSync::run($integration) : null;

        return $error === null ? back()->with('success', __('Integration saved.')) : back()->with('error', $error);
    }

    /**
     * "Allow internal destinations" switch shared by webhooks, notification channels and integrations (Onda 12).
     */
    public function destinations(Request $request, TelemetrySettings $telemetry): RedirectResponse
    {
        $telemetry->allow_internal_destinations = $request->validate(['allow_internal_destinations' => ['required', 'boolean']])['allow_internal_destinations'];
        $telemetry->save();

        return back()->with('success', __('Settings saved.'));
    }

    /**
     * "Sync now" of Zabbix (hosts, items, values) and Grafana (data source, dashboard).
     */
    public function sync(string $type): RedirectResponse
    {
        $integration = Integration::ofType($type) ?? abort(404);
        $error = IntegrationSync::run($integration);

        return $error === null ? back()->with('success', __('Integration synchronized.')) : back()->with('error', $error);
    }

    public function test(string $type): RedirectResponse
    {
        $integration = Integration::ofType($type) ?? abort(404);
        $error = IntegrationTypes::test($integration);
        $integration->forceFill(['last_error' => $error, 'last_sync_at' => $error === null ? now() : $integration->last_sync_at])->save();

        return $error === null ? back()->with('success', __('Connection OK.')) : back()->with('error', $error);
    }

    public function destroy(Request $request, string $type): RedirectResponse
    {
        $integration = Integration::ofType($type) ?? abort(404);
        if (isset($integration->config['token_id'])) {
            // The integration's API token goes with it.
            PersonalAccessToken::query()->whereKey($integration->config['token_id'])->delete();
        }
        $integration->delete();

        return back()->with('success', __('Integration disconnected.'));
    }

    /**
     * Zone deletion requested by a Terraform/Ansible token with "block zone deletion": confirmed (deleted) or dropped.
     */
    public function decideDeletion(Request $request, string $type, string $zoneId, ZoneDeletion $zones): RedirectResponse
    {
        $integration = Integration::ofType($type) ?? abort(404);
        $info = $integration->info ?? [];
        $pending = collect($info['pending_deletions'] ?? [])->keyBy('zone_id');
        abort_unless($pending->has($zoneId), 404);

        if ($request->boolean('confirm')) {
            /** @var User $user */
            $user = $request->user();
            $zones->delete($zoneId, $user);
        }
        $info['pending_deletions'] = $pending->except($zoneId)->values()->all();
        $integration->forceFill(['info' => $info])->save();

        return back()->with('success', $request->boolean('confirm') ? __('Zone deleted.') : __('Deletion request dropped.'));
    }

    private static function snippet(string $type, string $token): string
    {
        $base = rtrim((string) config('app.url'), '/');

        return match ($type) {
            'terraform' => "terraform {\n  required_providers {\n    magicdns = { source = \"magicdns/magicdns\" }\n  }\n}\n\nprovider \"magicdns\" {\n  endpoint = \"{$base}/api/v1\"\n  token    = \"{$token}\"\n}\n",
            'ansible' => "# group_vars/all.yml (collection magicdns.dns)\nmagicdns_url: \"{$base}\"\nmagicdns_token: \"{$token}\"\n",
            default => "scrape_configs:\n  - job_name: magicdns\n    scheme: ".(parse_url($base, PHP_URL_SCHEME) ?: 'https')."\n    metrics_path: /metrics\n    authorization:\n      credentials: \"{$token}\"\n    static_configs:\n      - targets: [\"".(parse_url($base, PHP_URL_HOST) ?: 'localhost')."\"]\n",
        };
    }
}
