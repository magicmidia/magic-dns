<?php

declare(strict_types=1);

namespace Modules\Telemetry\Http\Controllers;

use Illuminate\Http\Request;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Log;
use Illuminate\Support\Facades\RateLimiter;
use Illuminate\Support\Str;
use Modules\Telemetry\Models\PublicApi;
use Modules\Telemetry\Models\PublicApiKey;
use Modules\Telemetry\Support\PublicApi\PublicApiResponder;
use Symfony\Component\HttpFoundation\Response;

/**
 * Dynamic read-only router of /public/v1 (docs/16 C30, decision 8-15): only published APIs answer (a draft is a
 * 404); authentication per API (public, `X-API-Key`, key + origin), limits per IP or key, CORS, 24 h counters.
 */
final class PublicApiRouterController
{
    public function __invoke(Request $request, PublicApiResponder $responder): Response
    {
        $started = microtime(true);
        $path = '/'.ltrim($request->path(), '/');
        $match = self::route($request->isMethod('OPTIONS') ? null : $request->method(), $path);
        if ($match === null) {
            return response()->json(['message' => __('Not found.')], 404);
        }
        [$api, $params] = $match;
        if ($request->isMethod('OPTIONS')) {
            return self::cors($api, $request, response()->noContent()->withHeaders([
                'Access-Control-Allow-Methods' => $api->method.', OPTIONS', 'Access-Control-Allow-Headers' => 'X-API-Key, Content-Type', 'Access-Control-Max-Age' => '600',
            ]));
        }

        $key = null;
        $response = null;
        if ($api->auth !== 'public') {
            $key = PublicApiKey::findValid((string) $request->header('X-API-Key', ''));
            $response = match (true) {
                $key === null => response()->json(['message' => __('A valid API key is required.')], 401),
                ! $key->allows($api) => response()->json(['message' => __('This key may not use this API.')], 403),
                $api->auth === 'key_origin' && ! $key->allowsOrigin($request->header('Origin'), (string) $request->ip()) => response()->json(['message' => __('Origin not allowed for this key.')], 403),
                default => null,
            };
        }
        $response ??= self::limit($api, $key, (string) $request->ip());

        if ($response === null) {
            [$status, $payload] = $responder->data($api, $params, (int) $request->query('page', '1'));
            $response = PublicApiResponder::render($api, $request, $status, $payload);
            if ($status === 200 && $api->cache_ttl > 0) {
                $response->headers->set('Cache-Control', 'public, max-age='.$api->cache_ttl);
            }
        }
        if ($key !== null && ($key->last_used_at === null || $key->last_used_at->lt(now()->subMinute()))) {
            $key->forceFill(['last_used_at' => now()])->saveQuietly();
        }
        self::count($api, in_array($response->getStatusCode(), [401, 403, 429], true));
        if ($api->log_calls) {
            Log::channel('system')->info(sprintf('%s %s → %d', $request->method(), $path, $response->getStatusCode()), [
                'source' => 'web', 'api' => $api->name, 'key' => $key?->prefix, 'ip' => $request->ip(), 'status' => $response->getStatusCode(),
                'duration_ms' => (int) round((microtime(true) - $started) * 1000),
            ]);
        }

        return self::cors($api, $request, $response);
    }

    /**
     * @return array{0: PublicApi, 1: array<string, string>}|null
     */
    private static function route(?string $method, string $path): ?array
    {
        foreach (PublicApi::query()->where('published', true)->when($method !== null, fn ($q) => $q->where('method', $method))->get() as $api) {
            $params = $api->match($path);
            if ($params !== null) {
                return [$api, $params];
            }
        }

        return null;
    }

    /**
     * Per-minute limit of the API (per IP for public APIs, per key otherwise), the key's own per-minute limit across
     * APIs, and the API's daily quota.
     */
    private static function limit(PublicApi $api, ?PublicApiKey $key, string $ip): ?Response
    {
        $who = $key !== null ? 'key:'.$key->id : 'ip:'.$ip;
        $limits = [["public-api:{$api->id}:{$who}", $api->rpm, 60]];
        if ($key !== null) {
            $limits[] = ["public-api-key:{$key->id}", $key->rpm, 60];
        }
        if ($api->daily_quota > 0) {
            $limits[] = ["public-api-day:{$api->id}:{$who}", $api->daily_quota, 86400];
        }
        foreach ($limits as [$name, $max, $decay]) {
            if (RateLimiter::tooManyAttempts($name, $max)) {
                return response()->json(['message' => __('Too many requests.')], 429, ['Retry-After' => (string) RateLimiter::availableIn($name)]);
            }
        }
        foreach ($limits as [$name, , $decay]) {
            RateLimiter::hit($name, $decay);
        }

        return null;
    }

    private static function count(PublicApi $api, bool $denied): void
    {
        DB::table('public_api_stats')->upsert(
            [['id' => strtolower((string) Str::ulid()), 'public_api_id' => $api->id, 'hour' => now()->startOfHour(), 'calls' => 1, 'denied' => (int) $denied]],
            ['public_api_id', 'hour'],
            ['calls' => DB::raw('public_api_stats.calls + 1'), 'denied' => DB::raw('public_api_stats.denied + '.(int) $denied)],
        );
    }

    private static function cors(PublicApi $api, Request $request, Response $response): Response
    {
        $origin = $request->header('Origin');
        $allowed = array_map('trim', explode(',', $api->cors));
        if (in_array('*', $allowed, true)) {
            $response->headers->set('Access-Control-Allow-Origin', '*');
        } elseif ($origin !== null && in_array(rtrim($origin, '/'), array_map(fn (string $o): string => rtrim($o, '/'), $allowed), true)) {
            $response->headers->set('Access-Control-Allow-Origin', $origin);
            $response->headers->set('Vary', 'Origin');
        }

        return $response;
    }
}
