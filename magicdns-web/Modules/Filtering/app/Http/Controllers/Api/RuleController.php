<?php

declare(strict_types=1);

namespace Modules\Filtering\Http\Controllers\Api;

use Illuminate\Http\Resources\Json\AnonymousResourceCollection;
use Illuminate\Http\Response;
use Modules\Filtering\Actions\DeleteRuleAction;
use Modules\Filtering\Actions\SaveRuleAction;
use Modules\Filtering\Data\RuleData;
use Modules\Filtering\Http\Resources\RuleResource;
use Modules\Filtering\Models\FilterRule;
use Spatie\QueryBuilder\AllowedFilter;
use Spatie\QueryBuilder\QueryBuilder;

/**
 * Public API v1 filter rules (docs/08). `policy_id` null = global rule.
 */
final class RuleController
{
    public function index(): AnonymousResourceCollection
    {
        $rules = QueryBuilder::for(FilterRule::class)
            ->allowedFilters(AllowedFilter::exact('policy_id'), AllowedFilter::exact('action'), 'pattern')
            ->orderBy('id')
            ->get();

        return RuleResource::collection($rules);
    }

    public function store(RuleData $data, SaveRuleAction $save): RuleResource
    {
        return RuleResource::make($save->handle($data));
    }

    public function update(FilterRule $rule, RuleData $data, SaveRuleAction $save): RuleResource
    {
        return RuleResource::make($save->handle($data, $rule));
    }

    public function destroy(FilterRule $rule, DeleteRuleAction $delete): Response
    {
        $delete->handle($rule);

        return response()->noContent();
    }
}
