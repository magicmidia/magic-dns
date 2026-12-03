<?php

declare(strict_types=1);

namespace Modules\Core\Contracts;

use App\Models\User;

/**
 * Node lookup by name or IP for the Command Palette (docs/14 §5), implemented by Nodes.
 */
interface NodeSearch
{
    /**
     * Nodes the user may view (nodes.view, global or team scope) whose name, IPv4 or IPv6 contains $term, case-insensitive.
     * `manageable` = the user holds nodes.manage on it (cache flush, resync).
     *
     * @return list<array{id: string, name: string, status: string, manageable: bool}>
     */
    public function search(User $user, string $term, int $limit): array;
}
