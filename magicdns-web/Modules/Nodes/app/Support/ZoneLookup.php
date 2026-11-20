<?php

declare(strict_types=1);

namespace Modules\Nodes\Support;

use App\Models\User;
use Illuminate\Database\Query\Builder;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Str;
use Illuminate\Validation\ValidationException;
use Modules\Core\Enums\Permission;
use Modules\Core\Support\TeamAccess;

/**
 * Default-view zones inside a user's scope: resolving refs needs zones.view; adding/removing a link needs zones.manage
 * (LinkNodeZonesAction).
 * shortcut: reads Zones' table directly (no Zones read contract yet), like the Topology page.
 */
final class ZoneLookup
{
    /**
     * @return list<array{id: string, name: string, type: string}>
     */
    public static function visible(User $user, Permission $permission = Permission::ZonesView): array
    {
        return self::query($user, $permission)->orderBy('zones.name')->get(['zones.id', 'zones.name', 'zones.type'])
            ->map(fn (object $z): array => ['id' => (string) $z->id, 'name' => (string) $z->name, 'type' => (string) $z->type])
            ->values()->all();
    }

    /**
     * ULIDs or FQDNs → ids; anything unknown or outside the user's scope is a validation error on `zones.N`.
     *
     * @param  list<string>  $refs
     * @return list<string>
     *
     * @throws ValidationException
     */
    public static function resolve(User $user, array $refs): array
    {
        $ids = [];
        $errors = [];

        foreach ($refs as $i => $ref) {
            $id = self::query($user)
                ->where(fn (Builder $q) => Str::isUlid($ref)
                    ? $q->where('zones.id', strtolower($ref))
                    : $q->where('zones.name', rtrim(strtolower($ref), '.').'.'))
                ->value('zones.id');

            if ($id === null) {
                $errors["zones.{$i}"] = __('Unknown zone.');
            } else {
                $ids[] = (string) $id;
            }
        }

        if ($errors !== []) {
            throw ValidationException::withMessages($errors);
        }

        return $ids;
    }

    /**
     * The subset of $ids inside the user's $permission scope.
     *
     * @param  list<string>  $ids
     * @return list<string>
     */
    public static function within(User $user, array $ids, Permission $permission): array
    {
        return $ids === [] ? [] : self::query($user, $permission)->whereIn('zones.id', $ids)->pluck('zones.id')->map(strval(...))->values()->all();
    }

    private static function query(User $user, Permission $permission = Permission::ZonesView): Builder
    {
        return DB::table('zones')
            ->join('views', 'views.id', '=', 'zones.view_id')
            ->where('views.name', 'default')
            ->tap(fn (Builder $q) => TeamAccess::constrainZones($q, $user, $permission, 'zones.id'));
    }
}
