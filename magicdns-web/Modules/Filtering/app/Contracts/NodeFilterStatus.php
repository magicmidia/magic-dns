<?php

declare(strict_types=1);

namespace Modules\Filtering\Contracts;

use App\Models\User;

/**
 * Filter state reported by the nodes the user can see (docs/16 C13), implemented by the Nodes module: bundle
 * revision applied by magic-dnsd, rules it ignored (`filter_warnings`) and the last driver sync of external engines.
 */
interface NodeFilterStatus
{
    /**
     * @return list<array{node_id: string, node: string, driver: string, revision: int|null, warnings: list<string>, sync: array<string, mixed>|null}>
     */
    public function forUser(User $user): array;
}
