<?php

declare(strict_types=1);

namespace Modules\Filtering\Http\Controllers;

use App\Models\User;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\RedirectResponse;
use Illuminate\Http\Request;
use Illuminate\Validation\Rule;
use Modules\Filtering\Actions\CompileFilterBundleAction;
use Modules\Filtering\Contracts\NodeFilterStatus;
use Modules\Filtering\Enums\BlockMode;
use Modules\Filtering\Models\FilterBundle;
use Modules\Filtering\Settings\FilteringSettings;

/**
 * Default block answer and node filter status (docs/16 C13). Web and API v1 share it: API requests get JSON.
 */
final class FilteringSettingsController
{
    public function show(FilteringSettings $settings): JsonResponse
    {
        return response()->json(['data' => self::settings($settings)]);
    }

    public function update(Request $request, FilteringSettings $settings, CompileFilterBundleAction $compile): JsonResponse|RedirectResponse
    {
        $data = $request->validate([
            'default_block_mode' => ['required', Rule::enum(BlockMode::class)],
            'default_block_ipv4' => ['nullable', 'ipv4', 'required_if:default_block_mode,custom_ip'],
            'default_block_ipv6' => ['nullable', 'ipv6'],
        ]);

        $settings->default_block_mode = $data['default_block_mode'];
        $settings->default_block_ipv4 = $data['default_block_ipv4'] ?? null;
        $settings->default_block_ipv6 = $data['default_block_ipv6'] ?? null;
        $settings->save();
        activity()->withProperties($data)->log('filtering settings updated');
        // New bundle revision so nodes and external drivers pick the new default up.
        $bundle = $compile->handle();

        if ($request->is('api/*')) {
            return response()->json(['data' => [...self::settings($settings), 'bundle_revision' => $bundle->revision]]);
        }

        return back()->with('success', __('Filtering settings saved.'));
    }

    public function status(Request $request, NodeFilterStatus $nodes): JsonResponse
    {
        /** @var User $user */
        $user = $request->user();
        $bundle = FilterBundle::query()->orderByDesc('revision')->first(['revision', 'created_at']);

        return response()->json(['data' => [
            'bundle' => $bundle === null ? null : ['revision' => $bundle->revision, 'created_at' => $bundle->created_at?->toIso8601ZuluString()],
            'nodes' => $nodes->forUser($user),
        ]]);
    }

    /**
     * @return array{default_block_mode: string, default_block_ipv4: string|null, default_block_ipv6: string|null}
     */
    public static function settings(FilteringSettings $settings): array
    {
        return [
            'default_block_mode' => $settings->default_block_mode,
            'default_block_ipv4' => $settings->default_block_ipv4,
            'default_block_ipv6' => $settings->default_block_ipv6,
        ];
    }
}
