<?php

declare(strict_types=1);

namespace Modules\Filtering\Http\Controllers;

use Illuminate\Http\RedirectResponse;
use Illuminate\Http\Request;
use Modules\Filtering\Actions\DeletePolicyAction;
use Modules\Filtering\Actions\ReorderPoliciesAction;
use Modules\Filtering\Actions\SavePolicyAction;
use Modules\Filtering\Data\PolicyData;
use Modules\Filtering\Http\Controllers\Api\PolicyController as ApiPolicyController;
use Modules\Filtering\Models\FilterPolicy;

final class PolicyController
{
    public function store(PolicyData $data, SavePolicyAction $save): RedirectResponse
    {
        $save->handle($data);

        return back()->with('success', __('Policy saved.'));
    }

    public function update(FilterPolicy $policy, PolicyData $data, SavePolicyAction $save): RedirectResponse
    {
        $save->handle($data, $policy);

        return back()->with('success', __('Policy saved.'));
    }

    public function reorder(Request $request, ReorderPoliciesAction $reorder): RedirectResponse
    {
        $reorder->handle(ApiPolicyController::orderedIds($request));

        return back()->with('success', __('Priorities updated.'));
    }

    public function destroy(FilterPolicy $policy, DeletePolicyAction $delete): RedirectResponse
    {
        $delete->handle($policy);

        return back()->with('success', __('Policy deleted.'));
    }
}
