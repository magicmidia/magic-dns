<?php

declare(strict_types=1);

namespace Modules\Telemetry\Http\Controllers;

use Illuminate\Http\RedirectResponse;
use Illuminate\Http\Request;
use Illuminate\Support\Collection;
use Illuminate\Support\Facades\DB;
use Illuminate\Validation\Rule;
use Illuminate\Validation\Validator;
use Inertia\Inertia;
use Inertia\Response;
use Modules\Telemetry\Models\PublicApi;
use Modules\Telemetry\Support\PublicApi\PublicApiResponder;

/**
 * "APIs de consulta" tab of Integrations & APIs (M-INTEG, docs/16 C30): list with 24 h calls, 3-step form, test
 * console. Serving is PublicApiRouterController's job.
 */
final class PublicApiController
{
    public function index(): Response
    {
        $stats = self::stats();

        return Inertia::render('Telemetry::PublicApis', [
            'apis' => PublicApi::query()->orderBy('name')->get()->map(fn (PublicApi $api): array => [
                ...$api->only(['id', 'name', 'description', 'method', 'path', 'source', 'format', 'fields', 'include_internal', 'include_reverse',
                    'auth', 'rpm', 'daily_quota', 'cache_ttl', 'cors', 'published', 'log_calls']),
                'params' => $api->params(),
                'calls_24h' => (int) ($stats[$api->id]->calls ?? 0),
                'denied_24h' => (int) ($stats[$api->id]->denied ?? 0),
            ])->values(),
            'kpis' => [
                'calls_24h' => (int) $stats->sum('calls'),
                'denied_24h' => (int) $stats->sum('denied'),
                'published' => PublicApi::query()->where('published', true)->count(),
                'drafts' => PublicApi::query()->where('published', false)->count(),
            ],
            'sources' => PublicApi::SOURCES,
            'formats' => PublicApi::FORMATS,
            'auths' => PublicApi::AUTHS,
            'fields' => PublicApi::FIELDS,
            'baseUrl' => url('/'),
        ]);
    }

    public function store(Request $request): RedirectResponse
    {
        $api = PublicApi::query()->create(self::validated($request, null));

        return back()->with('success', $api->published ? __('API published.') : __('API saved as a draft.'));
    }

    public function update(Request $request, PublicApi $api): RedirectResponse
    {
        $api->update(self::validated($request, $api));

        return back()->with('success', __('API updated.'));
    }

    public function destroy(PublicApi $api): RedirectResponse
    {
        $api->delete();

        return back()->with('success', __('API deleted.'));
    }

    /**
     * Test console: runs the API (draft or published) with the given parameters, without key or limits.
     */
    public function console(Request $request, PublicApi $api, PublicApiResponder $responder): RedirectResponse
    {
        $data = $request->validate(['params' => ['present', 'array'], 'params.*' => ['nullable', 'string', 'max:255'],
            'page' => ['nullable', 'integer', 'min:1'], 'format' => ['nullable', 'in:json,text,xml']]);
        $params = [];
        foreach ($api->params() as $name) {
            $params[$name] = (string) ($data['params'][$name] ?? '');
        }
        [$status, $payload] = $responder->data($api, $params, (int) ($data['page'] ?? 1));
        $response = PublicApiResponder::render($api, Request::create('/', 'GET', ['format' => $data['format'] ?? '']), $status, $payload);
        Inertia::flash('apiTest', ['api_id' => $api->id, 'status' => $status, 'content_type' => $response->headers->get('Content-Type'), 'body' => $response->getContent()]);

        return back();
    }

    /**
     * Calls and denials of the last 24 h per API.
     *
     * @return Collection<array-key, \stdClass>
     */
    private static function stats(): Collection
    {
        return DB::table('public_api_stats')->where('hour', '>=', now()->subHours(24)->startOfHour())
            ->groupBy('public_api_id')->selectRaw('public_api_id, SUM(calls) AS calls, SUM(denied) AS denied')->get()->keyBy('public_api_id');
    }

    /**
     * @return array<string, mixed>
     */
    private static function validated(Request $request, ?PublicApi $api): array
    {
        $request->merge(['path' => '/'.trim((string) $request->input('path'), '/ ')]);
        $validator = validator($request->all(), [
            'name' => ['required', 'string', 'max:120'],
            'description' => ['nullable', 'string', 'max:1000'],
            'method' => ['required', 'in:GET,POST'],
            'path' => ['required', 'string', 'max:255', 'regex:#^/public/v1(/([A-Za-z0-9._~-]+|\{[a-z_][a-z0-9_]*\}))+$#',
                Rule::unique('public_apis')->where('method', (string) $request->input('method'))->ignore($api?->id)],
            'source' => ['required', Rule::in(PublicApi::SOURCES)],
            'format' => ['required', Rule::in(PublicApi::FORMATS)],
            'fields' => ['present', 'array'],
            'fields.*' => [Rule::in(PublicApi::FIELDS)],
            'include_internal' => ['required', 'boolean'],
            'include_reverse' => ['required', 'boolean'],
            'auth' => ['required', Rule::in(PublicApi::AUTHS)],
            'rpm' => ['required', 'integer', 'between:1,100000'],
            'daily_quota' => ['required', 'integer', 'between:0,100000000'],
            'cache_ttl' => ['required', 'integer', 'between:0,86400'],
            'cors' => ['required', 'string', 'max:1000', 'regex:#^(\*|https?://[A-Za-z0-9.-]+(:\d+)?(\s*,\s*https?://[A-Za-z0-9.-]+(:\d+)?)*)$#'],
            'published' => ['required', 'boolean'],
            'log_calls' => ['required', 'boolean'],
        ]);
        $validator->after(function (Validator $v) use ($request): void {
            preg_match_all('/\{[a-z_][a-z0-9_]*\}/i', (string) $request->input('path'), $m);
            $count = count($m[0]);
            $ok = match ($request->input('source')) {
                'availability' => $count === 1,
                'records' => $count === 2,
                'status' => $count === 0,
                default => $count <= 1,
            };
            if (! $ok && ! $v->errors()->has('path')) {
                $v->errors()->add('path', __('The path parameters do not fit this data source.'));
            }
        });

        return $validator->validate();
    }
}
