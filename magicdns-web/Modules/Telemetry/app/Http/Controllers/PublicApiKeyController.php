<?php

declare(strict_types=1);

namespace Modules\Telemetry\Http\Controllers;

use Illuminate\Http\RedirectResponse;
use Illuminate\Http\Request;
use Illuminate\Validation\Rule;
use Inertia\Inertia;
use Inertia\Response;
use Modules\Telemetry\Models\PublicApi;
use Modules\Telemetry\Models\PublicApiKey;

/**
 * "Chaves de API" tab of Integrations & APIs (M-INTEG, docs/16 C30): keys of the query APIs; the key is shown once.
 */
final class PublicApiKeyController
{
    public function index(): Response
    {
        return Inertia::render('Telemetry::ApiKeys', [
            'keys' => PublicApiKey::query()->orderByRaw('revoked_at IS NOT NULL')->orderBy('name')->get()->map(fn (PublicApiKey $k): array => [
                ...$k->only(['id', 'name', 'prefix', 'apis', 'origins', 'rpm']),
                'type' => str_starts_with($k->prefix, 'mdns_int_') ? 'internal' : 'public',
                'expires_at' => $k->expires_at?->toIso8601ZuluString(),
                'revoked_at' => $k->revoked_at?->toIso8601ZuluString(),
                'last_used_at' => $k->last_used_at?->toIso8601ZuluString(),
                'active' => $k->revoked_at === null && ($k->expires_at === null || $k->expires_at->isFuture()),
            ])->values(),
            'apis' => PublicApi::query()->orderBy('name')->get(['id', 'name', 'method', 'path']),
        ]);
    }

    public function store(Request $request): RedirectResponse
    {
        $data = self::validated($request, true);
        [$key, $plain] = PublicApiKey::issue([
            'name' => $data['name'], 'internal' => $data['type'] === 'internal', 'apis' => $data['apis'], 'origins' => $data['origins'], 'rpm' => (int) $data['rpm'],
            'expires_at' => isset($data['expires_in_days']) ? now()->addDays((int) $data['expires_in_days']) : null,
        ]);
        Inertia::flash('apiKey', ['id' => $key->id, 'prefix' => $key->prefix, 'key' => $plain]);

        return back()->with('success', __('Key created: copy it now, it will not be shown again.'));
    }

    public function update(Request $request, PublicApiKey $key): RedirectResponse
    {
        $data = self::validated($request, false);
        $key->update(['name' => $data['name'], 'apis' => $data['apis'], 'origins' => $data['origins'], 'rpm' => (int) $data['rpm']]);

        return back()->with('success', __('Key updated.'));
    }

    public function revoke(PublicApiKey $key): RedirectResponse
    {
        $key->update(['revoked_at' => $key->revoked_at ?? now()]);

        return back()->with('success', __('Key revoked.'));
    }

    public function destroy(PublicApiKey $key): RedirectResponse
    {
        $key->delete();

        return back()->with('success', __('Key deleted.'));
    }

    /**
     * @return array{name: string, type?: string, expires_in_days?: int|null, apis: list<string>, origins: list<string>, rpm: int|string}
     */
    private static function validated(Request $request, bool $creating): array
    {
        /** @var array{name: string, type?: string, expires_in_days?: int|null, apis: list<string>, origins: list<string>, rpm: int|string} */
        return $request->validate([
            'name' => ['required', 'string', 'max:120'],
            ...($creating ? ['type' => ['required', 'in:public,internal'], 'expires_in_days' => ['nullable', 'integer', 'between:1,3650']] : []),
            'apis' => ['present', 'array'],
            'apis.*' => ['string', Rule::exists('public_apis', 'id')],
            'origins' => ['required', 'array', 'min:1', 'max:50'],
            // `*`, a site origin (CORS) or a CIDR.
            'origins.*' => ['string', 'max:255', 'regex:#^(\*|https?://[A-Za-z0-9.-]+(:\d+)?|[0-9A-Fa-f:.]+/\d{1,3}|[0-9A-Fa-f:.]+)$#'],
            'rpm' => ['required', 'integer', 'between:1,100000'],
        ]);
    }
}
