<?php

declare(strict_types=1);

namespace Modules\Filtering\Http\Controllers\Api;

use Dedoc\Scramble\Attributes\QueryParameter;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Resources\Json\AnonymousResourceCollection;
use Illuminate\Http\Response;
use Modules\Filtering\Actions\DeleteBlocklistAction;
use Modules\Filtering\Actions\SaveBlocklistAction;
use Modules\Filtering\Data\BlocklistData;
use Modules\Filtering\Http\Resources\BlocklistResource;
use Modules\Filtering\Jobs\FetchBlocklistJob;
use Modules\Filtering\Models\Blocklist;
use Spatie\QueryBuilder\AllowedFilter;
use Spatie\QueryBuilder\QueryBuilder;

/**
 * Public API v1 blocklists (docs/08). Same actions as the Web UI.
 */
final class BlocklistController
{
    /**
     * List blocklists.
     */
    #[QueryParameter('filter[name]', description: 'Partial, case-insensitive.', type: 'string')]
    #[QueryParameter('filter[format]', description: 'hosts | domains | adblock | rpz (comma-separated).', type: 'string')]
    #[QueryParameter('filter[enabled]', description: '`true` or `false`.', type: 'boolean')]
    #[QueryParameter('sort', description: '`name` (default), `rules_count`, `last_fetched_at`, `updated_at`; prefix `-` for descending.', type: 'string')]
    public function index(): AnonymousResourceCollection
    {
        return BlocklistResource::collection(QueryBuilder::for(Blocklist::class)
            ->allowedFilters(AllowedFilter::partial('name'), AllowedFilter::exact('format'), AllowedFilter::exact('enabled'))
            ->allowedSorts('name', 'rules_count', 'last_fetched_at', 'updated_at')
            ->defaultSort('name')
            ->get());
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

    /**
     * Queue a download of every enabled list (`magic-dns-cli filter blocklist update --all`).
     */
    public function refreshAll(): JsonResponse
    {
        $ids = Blocklist::query()->where('enabled', true)->pluck('id');
        $ids->each(fn (string $id) => FetchBlocklistJob::dispatch($id));

        return response()->json(['message' => __('Download queued.'), 'queued' => $ids->count()], 202);
    }
}
