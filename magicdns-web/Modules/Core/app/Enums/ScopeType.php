<?php

declare(strict_types=1);

namespace Modules\Core\Enums;

/**
 * What a team scope points at (docs/06, Onda 8).
 */
enum ScopeType: string
{
    case Cluster = 'cluster';
    case Zone = 'zone';

    /**
     * shortcut: owning module's table read directly (no Nodes/Zones read contract yet).
     */
    public function table(): string
    {
        return match ($this) {
            self::Cluster => 'clusters',
            self::Zone => 'zones',
        };
    }
}
