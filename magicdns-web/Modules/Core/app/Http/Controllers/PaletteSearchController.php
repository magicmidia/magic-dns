<?php

declare(strict_types=1);

namespace Modules\Core\Http\Controllers;

use App\Models\User;
use Illuminate\Database\Query\Builder;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\DB;
use Modules\Core\Contracts\NodeSearch;
use Modules\Core\Contracts\ZoneSearch;
use Modules\Core\Enums\Permission;
use Modules\Core\Support\TeamAccess;

/**
 * Command Palette lookup (docs/14 §5, docs/16 C17): zones and nodes by name, records by FQDN or IP (operators
 * `tipo:`/`type:`, `zona:`/`zone:`, `ip:`), incidents by title and users by name/e-mail, each limited to what the
 * user may view (team scopes included). `scope` narrows to one group; the pages group is client-side.
 */
final class PaletteSearchController
{
    private const int LIMIT = 8;

    /** Records, incidents and users per group. */
    private const int GROUP_LIMIT = 5;

    public function __invoke(Request $request, ZoneSearch $zones): JsonResponse
    {
        $data = $request->validate([
            'q' => ['nullable', 'string', 'max:253'],
            'scope' => ['nullable', 'in:all,zones,records,nodes,users,pages,incidents'],
        ]);
        // Empty term (action pickers before typing) = the first zones/nodes.
        $raw = trim((string) ($data['q'] ?? ''));
        $scope = (string) ($data['scope'] ?? 'all');
        $user = $request->user();
        abort_if($user === null, 401);
        $wants = fn (string $group): bool => $scope === 'all' || $scope === $group;
        [$term, $operators] = self::parse($raw);

        return response()->json([
            'zones' => $wants('zones') && $user->can(Permission::ZonesView->value) ? $zones->search($user, $term, self::LIMIT) : [],
            // Nodes is a separate module: no binding = no node results.
            'nodes' => $wants('nodes') && $user->can(Permission::NodesView->value) && app()->bound(NodeSearch::class)
                ? app(NodeSearch::class)->search($user, $operators['ip'] ?? $term, self::LIMIT)
                : [],
            'records' => $wants('records') && $raw !== '' && $user->can(Permission::ZonesView->value) ? self::records($user, $term, $operators) : [],
            'incidents' => $wants('incidents') && $term !== '' && $user->can(Permission::TelemetryView->value) ? self::incidents($user, $term) : [],
            'users' => $wants('users') && $term !== '' && $user->checkPermissionTo(Permission::UsersManage->value) ? self::users($term) : [],
        ]);
    }

    /**
     * Splits `tipo:A zona:example.com ip:10.0.0.1 www` into the free term and the operators.
     *
     * @return array{0: string, 1: array{type?: string, zone?: string, ip?: string}}
     */
    public static function parse(string $raw): array
    {
        $operators = [];
        $rest = [];
        foreach (preg_split('/\s+/', $raw, -1, PREG_SPLIT_NO_EMPTY) ?: [] as $token) {
            if (preg_match('/^(tipo|type|zona|zone|ip):(.+)$/i', $token, $m) === 1) {
                $key = ['tipo' => 'type', 'zona' => 'zone'][strtolower($m[1])] ?? strtolower($m[1]);
                $operators[$key] = $key === 'type' ? strtoupper($m[2]) : strtolower($m[2]);
            } else {
                $rest[] = $token;
            }
        }

        return [implode(' ', $rest), $operators];
    }

    /**
     * Records whose FQDN contains the term, or whose content is the IP/prefix (bare IP term or `ip:`).
     * shortcut: reads Zones' tables directly (like DatabaseZoneSearch); move behind a Zones contract when one exists.
     *
     * @param  array{type?: string, zone?: string, ip?: string}  $operators
     * @return list<array{id: string, zone_id: string, zone: string, name: string, type: string, content: string}>
     */
    private static function records(User $user, string $term, array $operators): array
    {
        $term = strtolower(rtrim($term, '.'));
        // Term is an address, a CIDR or a partial IPv4 (`10.0.1`) → search contents instead of names.
        $looksIp = filter_var(preg_replace('#/\d+$#', '', $term), FILTER_VALIDATE_IP) !== false
            || preg_match('/^\d{1,3}(\.\d{1,3}){1,2}\.?$/', $term) === 1;
        $ip = $operators['ip'] ?? ($looksIp ? $term : null);
        // shortcut: IPv4 /8, /16, /24 become a text prefix (`10.1.`); other prefix lengths match the address as typed.
        if ($ip !== null && preg_match('#^(\d{1,3}(?:\.\d{1,3}){3})/(8|16|24)$#', $ip, $m) === 1) {
            $ip = implode('.', array_slice(explode('.', $m[1]), 0, (int) $m[2] / 8)).'.';
        } elseif ($ip !== null) {
            $ip = preg_replace('#/\d+$#', '', $ip) ?? $ip;
        }
        $like = fn (string $v): string => '%'.addcslashes($v, '%_\\').'%';

        $query = DB::table('records')->join('zones', 'zones.id', '=', 'records.zone_id')
            ->tap(fn (Builder $q) => TeamAccess::constrainZones($q, $user, Permission::ZonesView, 'zones.id'))
            ->when(isset($operators['type']), fn (Builder $q) => $q->where('records.type', $operators['type']))
            ->when(isset($operators['zone']), fn (Builder $q) => $q->whereLike('zones.name', $like(rtrim((string) $operators['zone'], '.'))));

        if ($ip !== null) {
            // Exact address, or a textual prefix (`10.0.1.` / `2001:db8:`) for partial addresses and ranges.
            if (filter_var($ip, FILTER_VALIDATE_IP) !== false) {
                $query->where('records.content', $ip);
            } else {
                $prefix = str_ends_with($ip, '.') || str_ends_with($ip, ':') ? $ip : $ip.'.';
                $query->whereLike('records.content', addcslashes($prefix, '%_\\').'%');
            }
        } elseif ($term !== '') {
            // Records store absolute names: exact FQDN first, then any name containing the term.
            $query->where(fn (Builder $q) => $q->where('records.name', $term.'.')->orWhereLike('records.name', $like($term)));
        }

        return $query->orderByRaw('length(records.name)')->orderBy('records.name')->limit(self::GROUP_LIMIT)
            ->get(['records.id', 'records.zone_id', 'zones.name as zone', 'records.name', 'records.type', 'records.content'])
            ->map(fn (object $r): array => [
                'id' => (string) $r->id, 'zone_id' => (string) $r->zone_id, 'zone' => rtrim((string) $r->zone, '.'),
                // Relative to the zone ('@' at the apex), as the palette renders it.
                'name' => self::relative((string) $r->name, (string) $r->zone), 'type' => (string) $r->type, 'content' => (string) $r->content,
            ])->values()->all();
    }

    private static function relative(string $name, string $zone): string
    {
        return match (true) {
            $name === $zone => '@',
            str_ends_with($name, '.'.$zone) => substr($name, 0, -strlen($zone) - 1),
            default => rtrim($name, '.'),
        };
    }

    /**
     * Incidents by title, open first; a team-scoped user sees those of nodes in its clusters or of its zones.
     * shortcut: reads Telemetry's/Nodes' tables directly; move behind a Telemetry contract when one exists.
     *
     * @return list<array{id: string, title: string, severity: string, status: string}>
     */
    private static function incidents(User $user, string $term): array
    {
        $scoped = TeamAccess::scopes($user, Permission::TelemetryView) !== null;

        return DB::table('incidents')
            ->whereLike('incidents.title', '%'.addcslashes($term, '%_\\').'%')
            ->when($scoped, fn (Builder $q) => $q->where(fn (Builder $w) => $w
                ->whereIn('incidents.node_id', DB::table('nodes')->select('nodes.id')
                    ->tap(fn (Builder $n) => TeamAccess::constrainClusters($n, $user, Permission::TelemetryView, 'nodes.cluster_id')))
                ->orWhereIn('incidents.zone_id', DB::table('zones')->select('zones.id')
                    ->tap(fn (Builder $z) => TeamAccess::constrainZones($z, $user, Permission::TelemetryView, 'zones.id')))))
            ->orderByRaw("CASE incidents.status WHEN 'open' THEN 0 WHEN 'acknowledged' THEN 1 ELSE 2 END")
            ->orderByDesc('incidents.created_at')
            ->limit(self::GROUP_LIMIT)
            ->get(['incidents.id', 'incidents.title', 'incidents.severity', 'incidents.status'])
            ->map(fn (object $i): array => ['id' => (string) $i->id, 'title' => (string) $i->title, 'severity' => (string) $i->severity, 'status' => (string) $i->status])
            ->values()->all();
    }

    /**
     * Users by name or e-mail (users.manage is global only).
     *
     * @return list<array{id: string, name: string, email: string}>
     */
    private static function users(string $term): array
    {
        $like = '%'.addcslashes($term, '%_\\').'%';

        return User::query()->where(fn ($q) => $q->whereLike('name', $like)->orWhereLike('email', $like))
            ->orderBy('name')->limit(self::GROUP_LIMIT)->get(['id', 'name', 'email'])
            ->map(fn (User $u): array => ['id' => $u->id, 'name' => $u->name, 'email' => $u->email])->values()->all();
    }
}
