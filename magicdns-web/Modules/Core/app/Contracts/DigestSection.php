<?php

declare(strict_types=1);

namespace Modules\Core\Contracts;

use App\Models\User;
use Carbon\CarbonInterface;

/**
 * Part of the weekly e-mail digest (docs/16 C28 `notify_weekly_digest`), tagged by the module that owns the data
 * (incidents and traffic: Telemetry; zone changes: Zones; nodes down: Nodes). Each one applies the user's scope.
 */
interface DigestSection
{
    public const string TAG = 'magicdns.digest';

    /**
     * What happened in [$from, $to) that $user may see; an empty list when there is nothing to say.
     *
     * @return list<array{title: string, lines: list<string>, url: string}>
     */
    public function sections(User $user, CarbonInterface $from, CarbonInterface $to): array;
}
