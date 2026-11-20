<?php

declare(strict_types=1);

namespace Modules\Zones\Http\Controllers\Api;

use Dedoc\Scramble\Attributes\QueryParameter;
use Illuminate\Http\Request;
use Illuminate\Http\Resources\Json\AnonymousResourceCollection;
use Illuminate\Http\Response;
use Modules\Zones\Actions\DeleteViewAction;
use Modules\Zones\Actions\UpsertViewAction;
use Modules\Zones\Data\ViewData;
use Modules\Zones\Http\Resources\ViewResource;
use Modules\Zones\Models\View;
use Spatie\QueryBuilder\QueryBuilder;

/**
 * `/api/v1/views` (docs/08, docs/14 §1). `{view}` = ULID or name.
 */
final class ViewController
{
    #[QueryParameter('filter[name]', 'Part of the view name.', type: 'string')]
    #[QueryParameter('sort', 'priority, name or created_at; prefix "-" for descending. Default: priority,name.', type: 'string')]
    public function index(Request $request): AnonymousResourceCollection
    {
        $views = QueryBuilder::for(View::query()->withCount(View::visibleZonesCount($request->user())))
            ->allowedFilters('name')
            ->allowedSorts('priority', 'name', 'created_at')
            ->defaultSort('priority', 'name')
            ->get();

        return ViewResource::collection($views);
    }

    public function show(View $view, Request $request): ViewResource
    {
        return ViewResource::make($view->loadCount(View::visibleZonesCount($request->user())));
    }

    public function store(ViewData $data, UpsertViewAction $upsert): ViewResource
    {
        // A freshly created model makes the resource answer 201.
        return ViewResource::make($upsert->handle($data)->loadCount('zones'));
    }

    public function update(View $view, ViewData $data, UpsertViewAction $upsert): ViewResource
    {
        return ViewResource::make($upsert->handle($data, $view)->loadCount('zones'));
    }

    public function destroy(View $view, DeleteViewAction $delete): Response
    {
        $delete->handle($view);

        return response()->noContent();
    }
}
