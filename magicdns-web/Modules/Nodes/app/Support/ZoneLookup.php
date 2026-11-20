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
 * Zones a user may link to nodes (zones.view scope, default view).
 * shortcut: reads Zones' table directly (no Zones read contract yet), like the Topology page.
 */
final class ZoneLookup
{
    /**
     * @return list<array{id: string, name: string, type: string}>
     */
    public static function visible(User $user): array
    {
        return self::query($user)->orderBy('zones.name')->get(['zones.id', 'zones.name', 'zones.type'])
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

    private static function query(User $user): Builder
    {
        return DB::table('zones')
            ->join('views', 'views.id', '=', 'zones.view_id')
            ->where('views.name', 'default')
            ->tap(fn (Builder $q) => TeamAccess::constrainZones($q, $user, Permission::ZonesView, 'zones.id'));
    }
}
