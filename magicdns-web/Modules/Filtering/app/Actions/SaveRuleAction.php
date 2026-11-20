<?php

declare(strict_types=1);

namespace Modules\Filtering\Actions;

use Illuminate\Support\Facades\DB;
use Modules\Filtering\Data\RuleData;
use Modules\Filtering\Models\FilterRule;
use Modules\Filtering\Validators\FilterValidator;

/**
 * Validates/normalizes the pattern, saves the rule (global when policy_id is null) and recompiles the bundle.
 */
final readonly class SaveRuleAction
{
    public function __construct(
        private FilterValidator $validator,
        private CompileFilterBundleAction $compile,
    ) {}

    public function handle(RuleData $data, ?FilterRule $rule = null): FilterRule
    {
        $pattern = $this->validator->pattern($data);
        $rule ??= new FilterRule;

        return DB::transaction(function () use ($rule, $data, $pattern): FilterRule {
            $rule->fill([
                'policy_id' => $data->policy_id === null ? null : strtolower($data->policy_id),
                'action' => $data->action,
                'match_type' => $data->match_type,
                'pattern' => $pattern,
                'comment' => $data->comment === null || trim($data->comment) === '' ? null : trim($data->comment),
                'enabled' => $data->enabled,
            ])->save();
            $this->compile->handle();

            return $rule;
        });
    }
}
