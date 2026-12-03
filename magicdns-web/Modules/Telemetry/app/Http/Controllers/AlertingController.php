<?php

declare(strict_types=1);

namespace Modules\Telemetry\Http\Controllers;

use Illuminate\Http\RedirectResponse;
use Illuminate\Http\Request;
use Illuminate\Validation\Rule;
use Inertia\Inertia;
use Inertia\Response;
use Modules\Telemetry\Actions\SaveNotificationChannelAction;
use Modules\Telemetry\Actions\SendNotificationAction;
use Modules\Telemetry\Enums\ChannelType;
use Modules\Telemetry\Enums\Severity;
use Modules\Telemetry\Models\AlertRule;
use Modules\Telemetry\Models\NotificationChannel;
use Modules\Telemetry\Settings\TelemetrySettings;
use Modules\Telemetry\Support\IncidentPayload;
use RuntimeException;

/**
 * Incident Center → Alerting (notifications.manage): notification channels, detector rules and log retention.
 */
final class AlertingController
{
    public function index(TelemetrySettings $settings): Response
    {
        return Inertia::render('Telemetry::Alerting', [
            'channels' => NotificationChannel::query()->orderBy('name')->get()->map(fn (NotificationChannel $c): array => [
                'id' => $c->id,
                'name' => $c->name,
                'type' => $c->type->value,
                'min_severity' => $c->min_severity->value,
                'enabled' => $c->enabled,
                // Secrets never leave the server: the form shows them as "set" and keeps them when left empty.
                'config' => array_diff_key($c->config, array_flip($c->type->secretKeys())),
                'options' => $c->options,
                'secrets_set' => array_values(array_intersect(array_keys(array_filter($c->config)), $c->type->secretKeys())),
            ])->values(),
            'rules' => AlertRule::query()->orderBy('category')->get()->map(fn (AlertRule $r): array => [
                'id' => $r->id, 'category' => $r->category->value, 'severity' => $r->severity->value,
                'enabled' => $r->enabled, 'thresholds' => (object) $r->thresholds,
            ])->values(),
            'types' => array_map(fn (ChannelType $t): array => ['value' => $t->value, 'keys' => $t->configKeys(), 'secrets' => $t->secretKeys()], ChannelType::cases()),
            'severities' => array_column(Severity::cases(), 'value'),
            'retentionDays' => $settings->retention_days,
        ]);
    }

    public function store(Request $request, SaveNotificationChannelAction $save): RedirectResponse
    {
        $save->handle($this->channelInput($request, true));

        return back()->with('success', __('Channel saved.'));
    }

    public function update(Request $request, NotificationChannel $channel, SaveNotificationChannelAction $save): RedirectResponse
    {
        $save->handle($this->channelInput($request, false), $channel);

        return back()->with('success', __('Channel saved.'));
    }

    public function destroy(NotificationChannel $channel): RedirectResponse
    {
        $channel->delete();

        return back()->with('success', __('Channel deleted.'));
    }

    public function test(NotificationChannel $channel, SendNotificationAction $send): RedirectResponse
    {
        try {
            $send->handle($channel, 'test', IncidentPayload::sample());
        } catch (RuntimeException $e) {
            return back()->withErrors(['test' => $e->getMessage()]);
        }

        return back()->with('success', __('Test notification sent to :name.', ['name' => $channel->name]));
    }

    public function updateRule(Request $request, AlertRule $rule): RedirectResponse
    {
        $keys = array_keys($rule->thresholds);
        $data = $request->validate([
            'severity' => ['required', Rule::enum(Severity::class)],
            'enabled' => ['required', 'boolean'],
            'thresholds' => ['array:'.implode(',', $keys)],
            // Zero would match every client/node each minute (an incident and notifications per client).
            'thresholds.*' => ['required', 'numeric', 'gt:0', 'max:1000000'],
        ]);

        // Only the seeded keys of each detector; ratios stay within (0, 1].
        $thresholds = array_map(fn (mixed $v): int|float => str_contains((string) $v, '.') ? (float) $v : (int) $v,
            array_replace($rule->thresholds, $data['thresholds'] ?? []));
        if (isset($thresholds['min_ratio']) && $thresholds['min_ratio'] > 1) {
            return back()->withErrors(['thresholds.min_ratio' => __('Use a ratio between 0 and 1.')]);
        }

        $rule->fill(['severity' => Severity::from($data['severity']), 'enabled' => $data['enabled'], 'thresholds' => $thresholds])->save();

        return back()->with('success', __('Alert rule saved.'));
    }

    public function updateRetention(Request $request, TelemetrySettings $settings): RedirectResponse
    {
        $settings->retention_days = (int) $request->validate(['retention_days' => ['required', 'integer', 'between:1,365']])['retention_days'];
        $settings->save();
        activity()->withProperties(['retention_days' => $settings->retention_days])->log('query log retention changed');

        return back()->with('success', __('Retention saved: older partitions are dropped by the daily job.'));
    }

    /**
     * @return array{name: string, type: string, min_severity: string, enabled: bool, config: array<string, mixed>, options: array<string, mixed>|null}
     */
    private function channelInput(Request $request, bool $creating): array
    {
        /** @var array{name: string, type?: string, min_severity: string, enabled: bool, config?: array<string, mixed>, options?: array<string, mixed>|null} $data */
        $data = $request->validate([
            'name' => ['required', 'string', 'max:120'],
            'type' => [$creating ? 'required' : 'prohibited', Rule::enum(ChannelType::class)],
            'min_severity' => ['required', Rule::enum(Severity::class)],
            'enabled' => ['required', 'boolean'],
            'config' => ['array'],
            'options' => ['nullable', 'array:quiet_hours,group_by_incident,auto_resolve'],
        ]);

        return ['name' => $data['name'], 'type' => $data['type'] ?? '', 'min_severity' => $data['min_severity'],
            'enabled' => (bool) $data['enabled'], 'config' => $data['config'] ?? [], 'options' => $data['options'] ?? null];
    }
}
