<?php

declare(strict_types=1);

namespace Modules\Zones\Http\Controllers;

use App\Models\User;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\RedirectResponse;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\DB;
use Illuminate\Validation\Rule;
use Inertia\Inertia;
use Inertia\Response;
use Modules\Core\Contracts\NodeSearch;
use Modules\Core\Enums\Permission;
use Modules\Core\Support\TeamAccess;
use Modules\Nodes\Contracts\NodeCommands;
use Modules\Zones\Settings\TransferSettings;

/**
 * Replications (docs/16 C31, M-REPL): `zone_transfers` rows (gateway `xfr` log entries + driver pushes as `sync`),
 * one card per visible server and "Sincronizar agora" (resync of every visible node the user may manage).
 */
final class ReplicationController
{
    public const array KINDS = ['axfr', 'ixfr', 'notify', 'sync', 'nats'];

    public const array STATUSES = ['ok', 'running', 'refused', 'failed', 'noop'];

    private const int LIMIT = 200;

    public function index(Request $request, NodeSearch $nodes): Response
    {
        $filters = self::filters($request);
        $visible = $nodes->search($request->user(), '', 500);

        return Inertia::render('Zones::Replications', [
            'transfers' => self::transfers($request->user(), $filters),
            'filters' => $filters,
            'kinds' => self::KINDS,
            'statuses' => self::STATUSES,
            'servers' => self::servers($visible),
            'policy' => self::policy(),
            'can' => ['sync' => array_filter($visible, fn (array $n): bool => $n['manageable']) !== []],
        ]);
    }

    /**
     * "Política" card (M-REPL): catalog/TSIG/allow defaults plus the node side of the global `transfer`/`hardening`
     * sections (C6); a null value = not set globally (the nodes' TOML applies).
     *
     * @return array<string, mixed>
     */
    public static function policy(): array
    {
        $sections = ZoneSettingsController::globalSections(['transfer', 'hardening']);

        return [
            ...app(TransferSettings::class)->toArray(),
            'notify' => $sections['transfer']['notify'] ?? null,
            'also_notify' => $sections['transfer']['also_notify'] ?? null,
            'weekly_full_axfr' => $sections['transfer']['weekly_full_axfr'] ?? null,
            'require_tsig' => $sections['hardening']['require_tsig_for_transfer'] ?? null,
        ];
    }

    public function apiIndex(Request $request): JsonResponse
    {
        return response()->json(['data' => self::transfers($request->user(), self::filters($request))]);
    }

    /**
     * "Sincronizar agora": resync every visible node the user may manage (nodes the user cannot manage are skipped).
     */
    public function sync(Request $request, NodeSearch $nodes, NodeCommands $commands): RedirectResponse
    {
        $count = 0;
        foreach ($nodes->search($request->user(), '', 500) as $node) {
            if ($node['manageable']) {
                $commands->resync($node['id'], $request->user());
                $count++;
            }
        }

        return back()->with('success', __('Resync requested on :count servers.', ['count' => $count]));
    }

    /**
     * @return array{kind: string, status: string, zone: string}
     */
    private static function filters(Request $request): array
    {
        $data = $request->validate([
            'kind' => ['nullable', Rule::in(self::KINDS)],
            'status' => ['nullable', Rule::in(self::STATUSES)],
            'zone' => ['nullable', 'string', 'max:255'],
        ]);

        return ['kind' => (string) ($data['kind'] ?? ''), 'status' => (string) ($data['status'] ?? ''), 'zone' => trim((string) ($data['zone'] ?? ''))];
    }

    /**
     * Latest rows of zones the user may view (rows without a zone only for an unrestricted zones.view).
     *
     * @param  array{kind: string, status: string, zone: string}  $filters
     * @return list<array<string, mixed>>
     */
    private static function transfers(User $user, array $filters): array
    {
        $query = DB::table('zone_transfers')
            ->leftJoin('nodes', 'nodes.id', '=', 'zone_transfers.node_id')
            ->when($filters['kind'] !== '', fn ($q) => $q->where('zone_transfers.kind', $filters['kind']))
            ->when($filters['status'] !== '', fn ($q) => $q->where('zone_transfers.status', $filters['status']))
            ->when($filters['zone'] !== '', fn ($q) => $q->whereRaw('LOWER(zone_transfers.zone_name) LIKE ?', ['%'.mb_strtolower($filters['zone']).'%']));
        if (! TeamAccess::unrestricted($user, Permission::ZonesView)) {
            TeamAccess::constrainZones($query, $user, Permission::ZonesView, 'zone_transfers.zone_id');
        }

        return $query->orderByDesc('zone_transfers.created_at')->limit(self::LIMIT)
            ->get(['zone_transfers.*', 'nodes.name as node_name'])
            ->map(fn (object $r): array => [
                'id' => (string) $r->id,
                'zone_id' => $r->zone_id,
                'zone_name' => (string) $r->zone_name,
                'kind' => (string) $r->kind,
                'node_id' => $r->node_id,
                'node' => $r->node_name,
                'peer' => $r->peer,
                'from_serial' => $r->from_serial === null ? null : (int) $r->from_serial,
                'to_serial' => $r->to_serial === null ? null : (int) $r->to_serial,
                'duration_ms' => $r->duration_ms === null ? null : (int) $r->duration_ms,
                'status' => (string) $r->status,
                'message' => $r->message,
                'created_at' => (string) $r->created_at,
            ])->values()->all();
    }

    /**
     * One card per visible node: role, most lagging link (lowest synced serial behind the zone), last contact.
     *
     * @param  list<array{id: string, name: string, status: string, manageable: bool}>  $visible
     * @return list<array<string, mixed>>
     */
    private static function servers(array $visible): array
    {
        $ids = array_column($visible, 'id');
        // shortcut: reads Nodes' nodes/node_zone_sync directly (no Nodes read contract yet), like the zone list's sync column.
        $nodes = DB::table('nodes')->whereIn('id', $ids)->orderBy('name')->get(['id', 'name', 'role', 'driver_type', 'status', 'last_heartbeat_at']);
        $links = DB::table('node_zone_sync')->join('zones', 'zones.id', '=', 'node_zone_sync.zone_id')
            ->whereIn('node_zone_sync.node_id', $ids)
            ->get(['node_zone_sync.node_id', 'node_zone_sync.synced_serial', 'node_zone_sync.lag_ms', 'zones.name', 'zones.serial'])
            ->groupBy('node_id');

        return $nodes->map(function (object $n) use ($links): array {
            $rows = $links->get($n->id, collect());
            $behind = $rows->filter(fn (object $r): bool => (int) $r->synced_serial < (int) $r->serial)
                ->sortBy(fn (object $r): int => (int) $r->synced_serial - (int) $r->serial)->first();

            return [
                'id' => (string) $n->id,
                'name' => (string) $n->name,
                'role' => (string) $n->role,
                'driver_type' => (string) $n->driver_type,
                'status' => (string) $n->status,
                'last_contact_at' => $n->last_heartbeat_at,
                'zones' => $rows->count(),
                'lagging' => $rows->filter(fn (object $r): bool => (int) $r->synced_serial < (int) $r->serial)->count(),
                'max_lag_ms' => (int) $rows->max('lag_ms'),
                'most_lagging' => $behind === null ? null : ['zone' => (string) $behind->name, 'synced_serial' => (int) $behind->synced_serial, 'serial' => (int) $behind->serial],
            ];
        })->values()->all();
    }
}
