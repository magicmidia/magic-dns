<?php

declare(strict_types=1);

namespace Modules\Nodes\States;

use Modules\Nodes\Models\Node;
use Spatie\ModelStates\State;
use Spatie\ModelStates\StateConfig;

/**
 * Stored as the lowercase name in nodes.status (pending | online | degraded | offline | isolated | maintenance).
 *
 * @extends State<Node>
 */
abstract class NodeState extends State
{
    public static function config(): StateConfig
    {
        return parent::config()
            ->default(Pending::class)
            ->allowTransitions([
                [Pending::class, Online::class],
                [Online::class, Degraded::class],
                [[Online::class, Degraded::class], Offline::class],
                [[Degraded::class, Offline::class, Isolated::class, Maintenance::class], Online::class],
                [[Pending::class, Online::class, Degraded::class, Offline::class], Isolated::class],
                [[Online::class, Degraded::class, Offline::class], Maintenance::class],
            ]);
    }
}
