<?php

declare(strict_types=1);

namespace Modules\Zones\Http\Controllers\Api;

use Dedoc\Scramble\Attributes\BodyParameter;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use Illuminate\Http\Resources\Json\AnonymousResourceCollection;
use Illuminate\Http\Response;
use Modules\Zones\Actions\CreateTsigKeyAction;
use Modules\Zones\Actions\DeleteTsigKeyAction;
use Modules\Zones\Http\Controllers\TsigKeyController as WebTsigKeyController;
use Modules\Zones\Http\Resources\TsigKeyResource;
use Modules\Zones\Models\TsigKey;

/**
 * `/api/v1/tsig-keys` (docs/08, docs/12 §4). The secret is returned only by `store`.
 */
final class TsigKeyController
{
    public function index(): AnonymousResourceCollection
    {
        return TsigKeyResource::collection(TsigKey::query()->orderBy('name')->get());
    }

    #[BodyParameter('name', 'Key name (FQDN).', required: true, type: 'string')]
    #[BodyParameter('algorithm', 'hmac-sha256 (default) or hmac-sha512.', type: 'string')]
    #[BodyParameter('secret', 'Base64, at least 16 bytes; omitted = 32 random bytes.', type: 'string')]
    public function store(Request $request, CreateTsigKeyAction $create): JsonResponse
    {
        ['key' => $key, 'secret' => $secret] = WebTsigKeyController::create($request, $create);

        return response()->json(['data' => [...TsigKeyResource::make($key)->resolve($request), 'secret' => $secret]], 201);
    }

    public function destroy(TsigKey $tsigKey, DeleteTsigKeyAction $delete): Response
    {
        $delete->handle($tsigKey);

        return response()->noContent();
    }
}
