<?php

declare(strict_types=1);

namespace Modules\Filtering\Http\Controllers;

use DateTimeZone;
use Illuminate\Http\RedirectResponse;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\DB;
use Inertia\Inertia;
use Inertia\Response;
use Modules\Core\Enums\Permission;
use Modules\Filtering\Actions\SimulateFilterAction;
use Modules\Filtering\Contracts\NodeFilterStatus;
use Modules\Filtering\Enums\BlocklistFormat;
use Modules\Filtering\Enums\BlockMode;
use Modules\Filtering\Enums\LogMode;
use Modules\Filtering\Http\Controllers\Api\SimulatorController;
use Modules\Filtering\Http\Resources\BlocklistResource;
use Modules\Filtering\Http\Resources\PolicyResource;
use Modules\Filtering\Http\Resources\RuleResource;
use Modules\Filtering\Models\Blocklist;
use Modules\Filtering\Models\FilterBundle;
use Modules\Filtering\Models\FilterPolicy;
use Modules\Filtering\Models\FilterRule;
use Modules\Filtering\Settings\FilteringSettings;

/**
 * Tela 5 (docs/04): one page, three tabs addressed by path so the sidebar can link each one.
 */
final class FilteringController
{
    public function index(Request $request, string $tab, FilteringSettings $settings, NodeFilterStatus $nodeStatus): Response
    {
        $blocklists = Blocklist::query()->orderBy('name')->get();
        $added = $blocklists->pluck('catalog_key')->filter()->all();
        $bundle = FilterBundle::query()->orderByDesc('revision')->first(['revision', 'created_at']);

        return Inertia::render('Filtering::Index', [
            'tab' => $tab,
            'blocklists' => BlocklistResource::collection($blocklists)->resolve($request),
            'policies' => PolicyResource::collection(FilterPolicy::query()->orderBy('priority')->orderBy('name')->get())->resolve($request),
            'rules' => RuleResource::collection(FilterRule::query()->orderBy('id')->get())->resolve($request),
            'catalog' => collect((array) config('filtering.catalog'))->map(fn (array $entry, string $key): array => [
                'key' => $key, ...$entry, 'added' => in_array($key, $added, true),
            ])->values(),
            'services' => collect((array) config('filtering.services'))->map(fn (array $s, string $key): array => ['key' => $key, 'name' => $s['name']])->values(),
            'timezones' => DateTimeZone::listIdentifiers(),
            'formats' => array_column(BlocklistFormat::cases(), 'value'),
            // docs/16 C37: AXFR source (TSIG keys of Zones, read directly: id/name only) and action per list.
            'tsigKeys' => DB::table('tsig_keys')->orderBy('name')->get(['id', 'name']),
            'blocklistActions' => ['nxdomain', 'nodata', 'redirect', 'log_only'],
            'blockModes' => array_column(BlockMode::cases(), 'value'),
            'logModes' => array_column(LogMode::cases(), 'value'),
            'bundle' => $bundle === null ? null : ['revision' => $bundle->revision, 'created_at' => $bundle->created_at?->toIso8601String()],
            // docs/16 C13: editable default block answer and what each node applied or ignored.
            'settings' => FilteringSettingsController::settings($settings),
            'nodeFilterStatus' => $request->user() === null ? [] : $nodeStatus->forUser($request->user()),
            'can' => ['manage' => $request->user()?->can(Permission::FilteringManage->value) ?? false],
        ]);
    }

    public function test(Request $request, SimulateFilterAction $simulate): RedirectResponse
    {
        Inertia::flash('simulation', SimulatorController::simulate($request, $simulate));

        return back();
    }
}
