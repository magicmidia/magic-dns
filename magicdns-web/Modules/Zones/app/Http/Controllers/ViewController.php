<?php

declare(strict_types=1);

namespace Modules\Zones\Http\Controllers;

use Illuminate\Database\Eloquent\Builder;
use Illuminate\Http\RedirectResponse;
use Illuminate\Http\Request;
use Inertia\Inertia;
use Inertia\Response;
use Modules\Zones\Actions\DeleteViewAction;
use Modules\Zones\Actions\UpsertViewAction;
use Modules\Zones\Data\ViewData;
use Modules\Zones\Models\View;

/**
 * Split-horizon views page (docs/14 §1): list for `zones.view`, changes for the global `zones.manage` (ViewPolicy).
 */
final class ViewController
{
    public function index(Request $request): Response
    {
        View::default();

        return Inertia::render('Zones::Views', [
            'views' => self::ordered()->withCount(View::visibleZonesCount($request->user()))->get()->map(fn (View $v): array => [
                'id' => $v->id,
                'name' => $v->name,
                'match_cidrs' => $v->match_cidrs,
                'priority' => $v->priority,
                'inherit_default' => (bool) $v->inherit_default,
                'zones_count' => (int) $v->zones_count,
                'is_default' => $v->isDefault(),
            ]),
            'can' => ['manage' => $request->user()?->can('manage', View::class) ?? false],
        ]);
    }

    public function store(ViewData $data, UpsertViewAction $upsert): RedirectResponse
    {
        $upsert->handle($data);

        return back()->with('success', __('View saved.'));
    }

    public function update(View $view, ViewData $data, UpsertViewAction $upsert): RedirectResponse
    {
        $upsert->handle($data, $view);

        return back()->with('success', __('View saved.'));
    }

    public function destroy(View $view, DeleteViewAction $delete): RedirectResponse
    {
        $delete->handle($view);

        return back()->with('success', __('View deleted.'));
    }

    /**
     * Evaluation order on the nodes: priority, then name; "default" always last.
     *
     * @return Builder<View>
     */
    public static function ordered(): Builder
    {
        return View::query()->orderByRaw('name = ?', [View::DEFAULT])->orderBy('priority')->orderBy('name');
    }
}
