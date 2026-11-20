<?php

declare(strict_types=1);

namespace Modules\Filtering\Http\Controllers\Api;

use Dedoc\Scramble\Attributes\BodyParameter;
use Dedoc\Scramble\Attributes\QueryParameter;
use Illuminate\Http\Request;
use Illuminate\Http\Resources\Json\AnonymousResourceCollection;
use Illuminate\Http\Response;
use Modules\Filtering\Actions\DeletePolicyAction;
use Modules\Filtering\Actions\ReorderPoliciesAction;
use Modules\Filtering\Actions\SavePolicyAction;
use Modules\Filtering\Data\PolicyData;
use Modules\Filtering\Http\Resources\PolicyResource;
use Modules\Filtering\Models\FilterPolicy;
use Spatie\QueryBuilder\AllowedFilter;
use Spatie\QueryBuilder\QueryBuilder;

/**
 * Public API v1 filter policies (docs/08), in evaluation order.
 */
final class PolicyController
{
    /**
     * List policies (evaluation order by default).
     */
    #[QueryParameter('filter[name]', description: 'Partial, case-insensitive.', type: 'string')]
    #[QueryParameter('filter[enabled]', description: '`true` or `false`.', type: 'boolean')]
    #[QueryParameter('sort', description: '`priority` (default, then name), `name`, `updated_at`; prefix `-` for descending.', type: 'string')]
    public function index(): AnonymousResourceCollection
    {
        return PolicyResource::collection(QueryBuilder::for(FilterPolicy::class)
            ->allowedFilters(AllowedFilter::partial('name'), AllowedFilter::exact('enabled'))
            ->allowedSorts('priority', 'name', 'updated_at')
            ->defaultSort('priority', 'name')
            ->get());
    }

    public function store(PolicyData $data, SavePolicyAction $save): PolicyResource
    {
        return PolicyResource::make($save->handle($data));
    }

    public function show(FilterPolicy $policy): PolicyResource
    {
        return PolicyResource::make($policy);
    }

    public function update(FilterPolicy $policy, PolicyData $data, SavePolicyAction $save): PolicyResource
    {
        return PolicyResource::make($save->handle($data, $policy));
    }

    public function destroy(FilterPolicy $policy, DeletePolicyAction $delete): Response
    {
        $delete->handle($policy);

        return response()->noContent();
    }

    #[BodyParameter('ids', description: 'Every policy ULID exactly once, in the new evaluation order.', required: true, type: 'array<string>')]
    public function reorder(Request $request, ReorderPoliciesAction $reorder): AnonymousResourceCollection
    {
        $reorder->handle(self::orderedIds($request));

        return $this->index();
    }

    /**
     * @return list<string>
     */
    public static function orderedIds(Request $request): array
    {
        $data = $request->validate(['ids' => ['present', 'array'], 'ids.*' => ['string', 'max:26']]);

        return array_values(array_map(strval(...), $data['ids']));
    }
}
