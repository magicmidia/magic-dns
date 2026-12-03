<?php

declare(strict_types=1);

namespace Modules\Telemetry\Http\Controllers;

use Illuminate\Http\RedirectResponse;
use Illuminate\Http\Request;
use Illuminate\Validation\Rule;
use Inertia\Inertia;
use Inertia\Response;
use Modules\Telemetry\Models\Webhook;
use Modules\Telemetry\Support\Webhooks\Webhooks;
use Throwable;

/**
 * "Webhooks" tab of Integrations & APIs (M-INTEG, docs/16 C30). The signing secret is write-only.
 */
final class WebhookController
{
    public function index(): Response
    {
        return Inertia::render('Telemetry::Webhooks', [
            'webhooks' => Webhook::query()->orderBy('url')->get()->map(fn (Webhook $w): array => [
                ...$w->only(['id', 'url', 'format', 'retries', 'timeout', 'events', 'active', 'last_status']),
                'secret_set' => (string) $w->secret !== '',
                'last_delivery_at' => $w->last_delivery_at?->toIso8601ZuluString(),
            ])->values(),
            'events' => Webhook::EVENTS,
            'formats' => Webhook::FORMATS,
        ]);
    }

    public function store(Request $request): RedirectResponse
    {
        Webhook::query()->create(self::validated($request));

        return back()->with('success', __('Webhook created.'));
    }

    public function update(Request $request, Webhook $webhook): RedirectResponse
    {
        $data = self::validated($request);
        if (($data['secret'] ?? '') === '') {
            unset($data['secret']); // write-only: empty keeps the stored one
        }
        $webhook->update($data);

        return back()->with('success', __('Webhook updated.'));
    }

    public function destroy(Webhook $webhook): RedirectResponse
    {
        $webhook->delete();

        return back()->with('success', __('Webhook deleted.'));
    }

    /**
     * "Enviar teste": one synchronous delivery of a `test` event.
     */
    public function test(Webhook $webhook): RedirectResponse
    {
        try {
            $status = Webhooks::send($webhook, Webhooks::testPayload())->status();
        } catch (Throwable $e) {
            $webhook->forceFill(['last_status' => 0, 'last_delivery_at' => now()])->saveQuietly();

            return back()->with('error', __('Test event failed: :error', ['error' => class_basename($e)]));
        }
        $webhook->forceFill(['last_status' => $status, 'last_delivery_at' => now()])->saveQuietly();

        return $status >= 200 && $status < 300
            ? back()->with('success', __('Test event sent · :status', ['status' => (string) $status]))
            : back()->with('error', __('The destination answered HTTP :status.', ['status' => (string) $status]));
    }

    /**
     * @return array<string, mixed>
     */
    private static function validated(Request $request): array
    {
        return $request->validate([
            'url' => ['required', 'url:http,https', 'max:500'],
            'format' => ['required', Rule::in(Webhook::FORMATS)],
            'secret' => ['nullable', 'string', 'min:16', 'max:255'],
            'retries' => ['required', 'integer', 'between:0,10'],
            'timeout' => ['required', 'integer', 'between:1,30'],
            'events' => ['required', 'array', 'min:1'],
            'events.*' => [Rule::in(Webhook::EVENTS)],
            'active' => ['required', 'boolean'],
        ]);
    }
}
