<?php

declare(strict_types=1);

namespace Modules\Zones\Listeners;

use Modules\Nodes\Events\NodeConfigSavedEvent;
use Modules\Zones\Actions\CompileCatalogZoneAction;
use Modules\Zones\Enums\ZoneType;
use Modules\Zones\Events\ZoneDeletedEvent;
use Modules\Zones\Events\ZoneUpdatedEvent;
use Modules\Zones\Models\Zone;
use Modules\Zones\Settings\TransferSettings;

/**
 * Keeps the catalog in step with its members (docs/16 C7): every publish or delete may add, change or drop one.
 * shortcut: recompiles on every publish (one indexed query when nothing changed); move to a debounced job if zone
 * churn makes it noticeable.
 */
final readonly class RecompileCatalogZone
{
    public function __construct(private CompileCatalogZoneAction $compile) {}

    public function zoneUpdated(ZoneUpdatedEvent $event): void
    {
        if (Zone::query()->whereKey($event->zoneId)->value('type') !== ZoneType::Catalog->value) {
            $this->recompile();
        }
    }

    public function zoneDeleted(ZoneDeletedEvent $event): void
    {
        $this->recompile();
    }

    /**
     * The catalog's also-notify is the global `transfer` node-config section (Onda 12).
     */
    public function nodeConfigSaved(NodeConfigSavedEvent $event): void
    {
        if ($event->section === 'transfer' && $event->scopeType === 'global') {
            $this->recompile();
        }
    }

    private function recompile(): void
    {
        if (app(TransferSettings::class)->catalog_enabled || Zone::query()->where('type', ZoneType::Catalog)->exists()) {
            $this->compile->handle();
        }
    }
}
