<?php

declare(strict_types=1);

namespace Modules\Filtering\Http\Controllers\Api;

use Illuminate\Http\Request;
use Illuminate\Http\Resources\Json\AnonymousResourceCollection;
use Illuminate\Http\Response;
use Modules\Filtering\Actions\DeletePolicyAction;
use Modules\Filtering\Actions\ReorderPoliciesAction;
use Modules\Filtering\Actions\SavePolicyAction;
use Modules\Filtering\Data\PolicyData;
use Modules\Filtering\Http\Resources\PolicyResource;
use Modules\Filtering\Models\FilterPolicy;

/**
 * Public API v1 filter policies (docs/08), in evaluation order.
 */
final class PolicyController
{
    public function index(): AnonymousResourceCollection
    {
        return PolicyResource::collection(FilterPolicy::query()->orderBy('priority')->orderBy('name')->get());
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
