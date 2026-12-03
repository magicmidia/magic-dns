<?php

declare(strict_types=1);

namespace Modules\Zones\Support;

use App\Models\User;
use Carbon\CarbonInterface;
use Modules\Core\Contracts\DigestSection;
use Modules\Zones\Models\Zone;
use Modules\Zones\Models\ZoneRevision;

/**
 * Weekly digest: published revisions of the zones the user can see, with the most changed ones.
 */
final class ZoneChangesDigest implements DigestSection
{
    public function sections(User $user, CarbonInterface $from, CarbonInterface $to): array
    {
        $counts = ZoneRevision::query()->where('created_at', '>=', $from)->where('created_at', '<', $to)
            ->whereIn('zone_id', Zone::query()->visibleTo($user)->select('zones.id'))
            ->groupBy('zone_id')->selectRaw('zone_id, count(*) AS changes')->pluck('changes', 'zone_id')
            ->map(fn ($changes): int => (int) $changes)->sortDesc();
        if ($counts->isEmpty()) {
            return [];
        }
        $names = Zone::query()->whereIn('id', $counts->keys()->take(5))->pluck('name', 'id');

        return [[
            'title' => __('Zone changes: :count in :zones zone(s)', ['count' => (string) $counts->sum(), 'zones' => (string) $counts->count()]),
            'lines' => $counts->take(5)->map(fn (int $changes, string $id): string => ($names[$id] ?? $id).' · '.$changes)->values()->all(),
            'url' => url('/zones'),
        ]];
    }
}
