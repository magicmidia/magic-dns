<?php

declare(strict_types=1);

namespace Modules\Telemetry\Http\Middleware;

use Closure;
use Illuminate\Http\Request;
use Modules\Telemetry\Models\Integration;
use Modules\Telemetry\Support\Integrations\IntegrationTypes;
use Modules\Zones\Contracts\ZoneDeletion;
use Symfony\Component\HttpFoundation\Response;

/**
 * "Block zone deletion" of the Terraform/Ansible integrations (docs/16 C29): `DELETE /api/v1/zones/{zone}` sent with
 * that integration's token is not executed; it waits for a confirmation on the Web (409 until then).
 */
final class GuardIntegrationZoneDeletion
{
    public function __construct(private ZoneDeletion $zones) {}

    public function handle(Request $request, Closure $next): Response
    {
        if (! $request->isMethod('DELETE') || $request->route()?->getName() !== 'api.v1.zones.destroy') {
            return $next($request);
        }
        $tokenId = $request->user('sanctum')?->currentAccessToken()?->getKey();
        $integration = $tokenId === null ? null : Integration::query()->whereIn('type', IntegrationTypes::TOKEN_TYPES)->get()
            ->first(fn (Integration $i): bool => (string) ($i->config['token_id'] ?? '') === (string) $tokenId && (bool) ($i->config['block_zone_deletion'] ?? false));
        if ($integration === null) {
            return $next($request);
        }

        $zone = $request->route('zone');
        $zoneId = strtolower(is_object($zone) && method_exists($zone, 'getKey') ? (string) $zone->getKey() : (string) $zone);
        $info = $integration->info ?? [];
        $pending = collect($info['pending_deletions'] ?? [])->keyBy('zone_id');
        if (! $pending->has($zoneId)) {
            $pending->put($zoneId, ['zone_id' => $zoneId, 'zone' => $this->zones->name($zoneId), 'requested_at' => now()->toIso8601ZuluString()]);
            $integration->forceFill(['info' => [...$info, 'pending_deletions' => $pending->values()->all()]])->save();
        }

        return response()->json([
            'message' => __('Zone deletion through this integration must be confirmed in the MagicDNS panel.'),
            'pending_confirmation' => true,
        ], 409);
    }
}
