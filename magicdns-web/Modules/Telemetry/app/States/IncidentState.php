<?php

declare(strict_types=1);

namespace Modules\Telemetry\States;

use Modules\Telemetry\Models\Incident;
use Spatie\ModelStates\State;
use Spatie\ModelStates\StateConfig;

/**
 * Stored as the lowercase name in incidents.status (open | acknowledged | resolved).
 *
 * @extends State<Incident>
 */
abstract class IncidentState extends State
{
    public static function config(): StateConfig
    {
        return parent::config()
            ->default(Open::class)
            ->allowTransition(Open::class, Acknowledged::class)
            ->allowTransition([Open::class, Acknowledged::class], Resolved::class);
    }
}
