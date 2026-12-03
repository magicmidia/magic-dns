<?php

declare(strict_types=1);

namespace Modules\Zones\Actions;

use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Log;
use Modules\Core\Settings\GeneralSettings;
use Modules\Zones\Enums\RecordType;
use Modules\Zones\Enums\ZoneType;
use Modules\Zones\Http\Controllers\ZoneSettingsController;
use Modules\Zones\Models\Record;
use Modules\Zones\Models\TsigKey;
use Modules\Zones\Models\View;
use Modules\Zones\Models\Zone;
use Modules\Zones\Settings\TransferSettings;
use Modules\Zones\Support\DomainName;

/**
 * RFC 9432 catalog zone, schema version 2 (docs/16 C7): `invalid.` SOA/NS, `version TXT "2"` and one
 * `<zone ulid>.zones PTR <member>` per native zone of the default view that has transfer on, `in_catalog` and no cluster
 * restriction. Republished only when its content or transfer settings change; removed when the catalog is off.
 */
final readonly class CompileCatalogZoneAction
{
    private const string INVALID = 'invalid.';

    public function __construct(private PublishZoneAction $publish, private DeleteZoneAction $delete) {}

    public function handle(): ?Zone
    {
        $settings = app(TransferSettings::class);
        $catalog = Zone::query()->where('type', ZoneType::Catalog)->first();

        if (! $settings->catalog_enabled) {
            if ($catalog !== null) {
                $this->delete->handle($catalog);
            }

            return null;
        }

        $name = DomainName::absolute($settings->catalog_zone_name) ?? 'catalog.magicdns.';
        $view = View::default();
        if (Zone::query()->where('view_id', $view->id)->where('name', $name)->where('type', '!=', ZoneType::Catalog)->exists()) {
            Log::warning('Catalog zone name is taken by another zone; catalog not published.', ['name' => $name]);

            return $catalog;
        }

        $transfer = [
            'transfer_allow' => $settings->default_allow,
            // The one default also-notify (Onda 12): the global `transfer` node-config section (C6).
            'also_notify' => array_values((array) (ZoneSettingsController::globalSections(['transfer'])['transfer']['also_notify'] ?? [])),
            'transfer_tsig_key_id' => $settings->default_tsig_key_id !== null && TsigKey::query()->whereKey($settings->default_tsig_key_id)->exists()
                ? $settings->default_tsig_key_id : null,
        ];
        $records = $this->records($name, $view);

        return DB::transaction(function () use ($catalog, $name, $view, $transfer, $records): Zone {
            $catalog ??= Zone::query()->create([
                'view_id' => $view->id, 'name' => $name, 'type' => ZoneType::Catalog, 'serial' => 0,
                'soa_primary_ns' => self::INVALID, 'soa_admin_email' => 'hostmaster@invalid', 'in_catalog' => false,
            ]);
            $catalog = Zone::query()->lockForUpdate()->findOrFail($catalog->id);

            $current = $catalog->records()->orderBy('name')->orderBy('type')->orderBy('content')->get()
                ->map(fn (Record $r): array => [$r->name, $r->type->value, $r->content])->all();
            $catalog->fill(['name' => $name, ...$transfer]);
            if ($current === array_map(fn (array $r): array => [$r['name'], $r['type']->value, $r['content']], $records)
                && ! $catalog->isDirty() && $catalog->revisions()->exists()) {
                return $catalog;
            }

            $catalog->save();
            $catalog->records()->delete();
            foreach ($records as $record) {
                $catalog->records()->create($record);
            }
            $this->publish->handle($catalog);

            return $catalog->refresh();
        });
    }

    /**
     * Desired records, in the same order the comparison reads them back.
     *
     * @return list<array{name: string, type: RecordType, content: string, ttl: int}>
     */
    private function records(string $name, View $view): array
    {
        $ttl = app(GeneralSettings::class)->default_ttl;
        $records = [
            ['name' => $name, 'type' => RecordType::NS, 'content' => self::INVALID, 'ttl' => $ttl],
            ['name' => 'version.'.$name, 'type' => RecordType::TXT, 'content' => '2', 'ttl' => $ttl],
        ];

        $members = Zone::query()
            ->where('type', ZoneType::Native)
            ->where('in_catalog', true)
            ->where('view_id', $view->id)
            ->whereNotIn('id', DB::table('zone_clusters')->select('zone_id'))
            ->get(['id', 'name', 'type', 'transfer_allow', 'transfer_tsig_key_id'])
            ->filter(fn (Zone $zone): bool => $zone->transferEnabled());
        foreach ($members as $member) {
            $records[] = ['name' => strtolower($member->id).'.zones.'.$name, 'type' => RecordType::PTR, 'content' => $member->name, 'ttl' => $ttl];
        }

        usort($records, fn (array $a, array $b): int => [$a['name'], $a['type']->value, $a['content']] <=> [$b['name'], $b['type']->value, $b['content']]);

        return $records;
    }
}
