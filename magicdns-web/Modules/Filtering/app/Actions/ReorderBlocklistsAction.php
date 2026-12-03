<?php

declare(strict_types=1);

namespace Modules\Filtering\Actions;

use Illuminate\Support\Facades\DB;
use Illuminate\Validation\ValidationException;
use Modules\Filtering\Models\Blocklist;

/**
 * List order (M-CFG-SEG) → priorities 10, 20, 30… (lower first) and a new filter revision. Needs every list exactly once.
 */
final readonly class ReorderBlocklistsAction
{
    public function __construct(private CompileFilterBundleAction $compile) {}

    /**
     * @param  list<string>  $ids
     */
    public function handle(array $ids): void
    {
        $ids = array_map(strtolower(...), $ids);
        $all = Blocklist::query()->pluck('id')->all();

        if (count($ids) !== count(array_unique($ids)) || array_diff($all, $ids) !== [] || array_diff($ids, $all) !== []) {
            throw ValidationException::withMessages(['ids' => __('Send every list exactly once.')]);
        }

        DB::transaction(function () use ($ids): void {
            foreach ($ids as $i => $id) {
                Blocklist::query()->findOrFail($id)->update(['priority' => ($i + 1) * 10]);
            }
            $this->compile->handle();
        });
    }
}
