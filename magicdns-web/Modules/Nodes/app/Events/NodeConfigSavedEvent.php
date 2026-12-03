<?php

declare(strict_types=1);

namespace Modules\Nodes\Events;

/**
 * A node-config section was saved or reset at a scope (docs/16 C6); Zones recompiles the catalog zone when the global
 * `transfer` section (the default also-notify) changes.
 */
final readonly class NodeConfigSavedEvent
{
    public function __construct(public string $section, public string $scopeType, public string $scopeId) {}
}
