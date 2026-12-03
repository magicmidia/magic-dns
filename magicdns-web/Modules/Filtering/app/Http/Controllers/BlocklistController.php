<?php

declare(strict_types=1);

namespace Modules\Filtering\Http\Controllers;

use Illuminate\Http\RedirectResponse;
use Illuminate\Http\Request;
use Modules\Filtering\Actions\DeleteBlocklistAction;
use Modules\Filtering\Actions\ReorderBlocklistsAction;
use Modules\Filtering\Actions\SaveBlocklistAction;
use Modules\Filtering\Data\BlocklistData;
use Modules\Filtering\Http\Controllers\Api\PolicyController as ApiPolicyController;
use Modules\Filtering\Jobs\FetchBlocklistJob;
use Modules\Filtering\Models\Blocklist;

final class BlocklistController
{
    public function store(BlocklistData $data, SaveBlocklistAction $save): RedirectResponse
    {
        $save->handle($data);

        return back()->with('success', __('Blocklist saved.'));
    }

    public function update(Blocklist $blocklist, BlocklistData $data, SaveBlocklistAction $save): RedirectResponse
    {
        $save->handle($data, $blocklist);

        return back()->with('success', __('Blocklist saved.'));
    }

    public function reorder(Request $request, ReorderBlocklistsAction $reorder): RedirectResponse
    {
        $reorder->handle(ApiPolicyController::orderedIds($request));

        return back()->with('success', __('Order updated.'));
    }

    public function toggle(Blocklist $blocklist, Request $request, SaveBlocklistAction $save): RedirectResponse
    {
        $save->setEnabled($blocklist, $request->boolean('enabled'));

        return back()->with('success', __('Blocklist saved.'));
    }

    public function catalog(Request $request, SaveBlocklistAction $save): RedirectResponse
    {
        $save->fromCatalog((string) $request->validate(['catalog_key' => ['required', 'string', 'max:64']])['catalog_key']);

        return back()->with('success', __('List added (disabled). Enable it to download.'));
    }

    public function refresh(Blocklist $blocklist): RedirectResponse
    {
        FetchBlocklistJob::dispatch($blocklist->id);

        return back()->with('success', __('Download queued.'));
    }

    public function destroy(Blocklist $blocklist, DeleteBlocklistAction $delete): RedirectResponse
    {
        $delete->handle($blocklist);

        return back()->with('success', __('Blocklist deleted.'));
    }
}
