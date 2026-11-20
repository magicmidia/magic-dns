<?php

declare(strict_types=1);

namespace Modules\Core\Http\Controllers;

use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use Modules\Core\Contracts\NodeSearch;
use Modules\Core\Contracts\ZoneSearch;
use Modules\Core\Enums\Permission;

/**
 * Command Palette lookup (docs/14 §5): zones and nodes by name, each limited to what the user may view.
 */
final class PaletteSearchController
{
    private const int LIMIT = 8;

    public function __invoke(Request $request, ZoneSearch $zones): JsonResponse
    {
        // Empty term (action pickers before typing) = the first zones/nodes.
        $term = trim((string) ($request->validate(['q' => ['nullable', 'string', 'max:253']])['q'] ?? ''));
        $user = $request->user();
        abort_if($user === null, 401);

        return response()->json([
            'zones' => $user->can(Permission::ZonesView->value) ? $zones->search($user, $term, self::LIMIT) : [],
            // Nodes is a separate module: no binding = no node results.
            'nodes' => $user->can(Permission::NodesView->value) && app()->bound(NodeSearch::class)
                ? app(NodeSearch::class)->search($user, $term, self::LIMIT)
                : [],
        ]);
    }
}
