<?php

declare(strict_types=1);

namespace Modules\Filtering\Actions;

use Illuminate\Support\Facades\DB;
use Modules\Core\Support\Dialect;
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
            if (Dialect::isPgsql()) {
                DB::update('UPDATE filter_policies SET blocklist_ids = blocklist_ids - ?, updated_at = now() WHERE jsonb_exists(blocklist_ids, ?)', [$blocklist->id, $blocklist->id]);
            } else {
                DB::table('filter_policies')->whereJsonContains('blocklist_ids', $blocklist->id)->get(['id', 'blocklist_ids'])
                    ->each(fn (object $row) => DB::table('filter_policies')->where('id', $row->id)->update([
                        'blocklist_ids' => json_encode(array_values(array_diff(json_decode((string) $row->blocklist_ids, true), [$blocklist->id])), JSON_THROW_ON_ERROR),
                        'updated_at' => now(),
                    ]));
            }
            $blocklist->delete();
            $this->compile->handle();
        });
    }
}
