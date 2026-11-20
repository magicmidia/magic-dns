<?php

declare(strict_types=1);

namespace Modules\Filtering\Actions;

use Illuminate\Support\Facades\DB;
use Modules\Filtering\Models\FilterPolicy;

/**
 * Deletes the policy (its rules cascade) and recompiles the bundle.
 */
final readonly class DeletePolicyAction
{
    public function __construct(private CompileFilterBundleAction $compile) {}

    public function handle(FilterPolicy $policy): void
    {
        DB::transaction(function () use ($policy): void {
            $policy->delete();
            $this->compile->handle();
        });
    }
}
