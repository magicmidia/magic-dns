<?php

declare(strict_types=1);

namespace Modules\Filtering\Actions;

use Illuminate\Support\Facades\DB;
use Modules\Filtering\Models\FilterRule;

final readonly class DeleteRuleAction
{
    public function __construct(private CompileFilterBundleAction $compile) {}

    public function handle(FilterRule $rule): void
    {
        DB::transaction(function () use ($rule): void {
            $rule->delete();
            $this->compile->handle();
        });
    }
}
