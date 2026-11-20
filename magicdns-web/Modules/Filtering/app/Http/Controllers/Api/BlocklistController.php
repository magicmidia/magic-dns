<?php

declare(strict_types=1);

namespace Modules\Filtering\Http\Controllers\Api;

use Illuminate\Http\JsonResponse;
use Illuminate\Http\Resources\Json\AnonymousResourceCollection;
use Illuminate\Http\Response;
use Modules\Filtering\Actions\DeleteBlocklistAction;
use Modules\Filtering\Actions\SaveBlocklistAction;
use Modules\Filtering\Data\BlocklistData;
use Modules\Filtering\Http\Resources\BlocklistResource;
use Modules\Filtering\Jobs\FetchBlocklistJob;
use Modules\Filtering\Models\Blocklist;

/**
 * Public API v1 blocklists (docs/08). Same actions as the Web UI.
 */
final class BlocklistController
{
    public function index(): AnonymousResourceCollection
    {
        return BlocklistResource::collection(Blocklist::query()->orderBy('name')->get());
    }

    public function store(BlocklistData $data, SaveBlocklistAction $save): BlocklistResource
    {
        // A freshly created model makes the resource answer 201.
        return BlocklistResource::make($save->handle($data));
    }

    public function show(Blocklist $blocklist): BlocklistResource
    {
        return BlocklistResource::make($blocklist);
    }

    public function update(Blocklist $blocklist, BlocklistData $data, SaveBlocklistAction $save): BlocklistResource
    {
        return BlocklistResource::make($save->handle($data, $blocklist));
    }

    public function destroy(Blocklist $blocklist, DeleteBlocklistAction $delete): Response
    {
        $delete->handle($blocklist);

        return response()->noContent();
    }

    public function refresh(Blocklist $blocklist): JsonResponse
    {
        FetchBlocklistJob::dispatch($blocklist->id);

        return response()->json(['message' => __('Download queued.')], 202);
    }
}
