<?php

declare(strict_types=1);

namespace Modules\Filtering\Http\Controllers\Api;

use Dedoc\Scramble\Attributes\BodyParameter;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use Modules\Filtering\Actions\SimulateFilterAction;

/**
 * `POST /api/v1/filtering/test` (docs/10 §5).
 */
final class SimulatorController
{
    /**
     * Simulate the filter decision for a domain and client.
     */
    #[BodyParameter('domain', description: 'Domain to resolve.', required: true, type: 'string')]
    #[BodyParameter('client', description: 'Client IP.', required: true, type: 'string')]
    #[BodyParameter('mac', description: 'Client MAC (aa:bb:cc:dd:ee:ff).', type: 'string')]
    #[BodyParameter('client_id', description: 'DoH/DoT/DoQ Client ID.', type: 'string')]
    public function __invoke(Request $request, SimulateFilterAction $simulate): JsonResponse
    {
        return response()->json(self::simulate($request, $simulate));
    }

    /**
     * Shared with the Web simulator.
     *
     * @return array<string, mixed>
     */
    public static function simulate(Request $request, SimulateFilterAction $simulate): array
    {
        $data = $request->validate([
            'domain' => ['required', 'string', 'max:255'],
            'client' => ['required', 'string', 'max:64'],
            'mac' => ['nullable', 'string', 'max:32'],
            'client_id' => ['nullable', 'string', 'max:63'],
        ]);

        return $simulate->handle($data['domain'], $data['client'], $data['mac'] ?? null, clientId: $data['client_id'] ?? null);
    }
}
