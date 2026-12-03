<?php

declare(strict_types=1);

namespace Modules\Core\Contracts;

use App\Models\User;
use Symfony\Component\HttpKernel\Exception\HttpException;

/**
 * Global cluster filter (docs/16 C14), implemented by Nodes: the clusters a user can see, the one selected
 * (`?cluster=` / `filter[cluster]` wins over the saved preference) and the nodes it narrows screens and APIs to.
 */
interface ClusterScope
{
    /**
     * @return list<array{id: string, name: string}>
     */
    public function options(User $user): array;

    /**
     * $requested: '' or 'all' = no filter; any other value must be a cluster the user can see (403 otherwise).
     * null = not in the request: the saved preference when $usePreference (Web), else no filter (API).
     *
     * @throws HttpException
     */
    public function selected(User $user, ?string $requested, bool $usePreference = true): ?string;

    /**
     * Nodes of $clusterId (null = no restriction).
     *
     * @return list<string>|null
     */
    public function nodeIds(?string $clusterId): ?array;
}
