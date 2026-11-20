<?php

declare(strict_types=1);

namespace Modules\Filtering\Actions;

use Illuminate\Support\Facades\DB;
use Modules\Filtering\Models\Blocklist;

/**
 * Deletes the list (content cascades), unlinks it from every policy and recompiles the bundle.
 */
final readonly class DeleteBlocklistAction
{
    public function __construct(private CompileFilterBundleAction $compile) {}

    public function handle(Blocklist $blocklist): void
    {
        DB::transaction(function () use ($blocklist): void {
            DB::update('UPDATE filter_policies SET blocklist_ids = blocklist_ids - ?, updated_at = now() WHERE jsonb_exists(blocklist_ids, ?)', [$blocklist->id, $blocklist->id]);
            $blocklist->delete();
            $this->compile->handle();
        });
    }
}
