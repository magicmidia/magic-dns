<?php

declare(strict_types=1);

namespace Modules\Filtering\Support;

use Modules\Filtering\Contracts\FilterBundles;
use Modules\Filtering\Models\Blocklist;
use Modules\Filtering\Models\FilterBundle;

final class EloquentFilterBundles implements FilterBundles
{
    public function current(): ?array
    {
        $bundle = FilterBundle::current();

        if ($bundle === null) {
            return null;
        }

        // docs/16 C37: AXFR lists have no URL an external engine could download; they stay magic-dnsd only.
        /** @var list<array{id: string, sha256: string, entries: int}> $lists */
        $lists = $bundle->bundle['blocklists'] ?? [];
        $sources = Blocklist::query()->whereIn('id', array_column($lists, 'id'))->get(['id', 'name', 'source_url'])->keyBy('id');

        return [
            'revision' => $bundle->revision,
            'bundle' => $bundle->bundle,
            'blocklists' => array_values(array_filter(array_map(fn (array $l): ?array => $sources->has($l['id']) && $sources[$l['id']]->source_url !== null ? [
                'id' => $l['id'],
                'name' => $sources[$l['id']]->name,
                'url' => $sources[$l['id']]->source_url,
                'sha256' => $l['sha256'],
                'entries' => $l['entries'],
            ] : null, $lists))),
        ];
    }
}
