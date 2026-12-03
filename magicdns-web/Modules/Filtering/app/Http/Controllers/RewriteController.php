<?php

declare(strict_types=1);

namespace Modules\Filtering\Http\Controllers;

use Illuminate\Http\JsonResponse;
use Illuminate\Http\RedirectResponse;
use Illuminate\Http\Request;
use Illuminate\Http\Response;
use Modules\Filtering\Actions\SaveRewriteAction;
use Modules\Filtering\Models\FilterRewrite;

/**
 * Internal-DNS rewrites (docs/16 C40), Web and API v1 `/filtering/rewrites`.
 */
final class RewriteController
{
    public function store(Request $request, SaveRewriteAction $save): RedirectResponse
    {
        $save->handle($request->validate(SaveRewriteAction::rules()));

        return back()->with('success', __('Rewrite saved.'));
    }

    public function update(FilterRewrite $rewrite, Request $request, SaveRewriteAction $save): RedirectResponse
    {
        $save->handle($request->validate(SaveRewriteAction::rules()), $rewrite);

        return back()->with('success', __('Rewrite saved.'));
    }

    public function destroy(FilterRewrite $rewrite, SaveRewriteAction $save): RedirectResponse
    {
        $save->delete($rewrite);

        return back()->with('success', __('Rewrite deleted.'));
    }

    public function apiIndex(): JsonResponse
    {
        return response()->json(['data' => FilterRewrite::query()->orderBy('domain')->get()->map(fn (FilterRewrite $r): array => $r->summary())->values()]);
    }

    public function apiStore(Request $request, SaveRewriteAction $save): JsonResponse
    {
        return response()->json(['data' => $save->handle($request->validate(SaveRewriteAction::rules()))->summary()], 201);
    }

    public function apiUpdate(FilterRewrite $rewrite, Request $request, SaveRewriteAction $save): JsonResponse
    {
        return response()->json(['data' => $save->handle($request->validate(SaveRewriteAction::rules()), $rewrite)->summary()]);
    }

    public function apiDestroy(FilterRewrite $rewrite, SaveRewriteAction $save): Response
    {
        $save->delete($rewrite);

        return response()->noContent();
    }
}
