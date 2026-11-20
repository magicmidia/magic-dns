<?php

declare(strict_types=1);

namespace Modules\Filtering\Http\Controllers;

use Illuminate\Http\RedirectResponse;
use Modules\Filtering\Actions\DeleteRuleAction;
use Modules\Filtering\Actions\SaveRuleAction;
use Modules\Filtering\Data\RuleData;
use Modules\Filtering\Models\FilterRule;

final class RuleController
{
    public function store(RuleData $data, SaveRuleAction $save): RedirectResponse
    {
        $save->handle($data);

        return back()->with('success', __('Rule saved.'));
    }

    public function update(FilterRule $rule, RuleData $data, SaveRuleAction $save): RedirectResponse
    {
        $save->handle($data, $rule);

        return back()->with('success', __('Rule saved.'));
    }

    public function destroy(FilterRule $rule, DeleteRuleAction $delete): RedirectResponse
    {
        $delete->handle($rule);

        return back()->with('success', __('Rule deleted.'));
    }
}
