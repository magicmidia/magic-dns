<?php

declare(strict_types=1);

namespace Modules\Core\Http\Controllers;

use App\Models\User;
use Illuminate\Http\RedirectResponse;
use Illuminate\Http\Request;
use Modules\Core\Contracts\ClusterScope;

/**
 * The signed-in user's UI preferences (docs/16 C14). Today only the global cluster filter.
 */
final class PreferencesController
{
    public function update(Request $request, ClusterScope $clusters): RedirectResponse
    {
        $data = $request->validate(['cluster_id' => ['present', 'nullable', 'string', 'max:26']]);
        /** @var User $user */
        $user = $request->user();

        // 403 for a cluster outside the user's scope; null/'' = all clusters.
        $cluster = $clusters->selected($user, (string) ($data['cluster_id'] ?? ''), usePreference: false);
        $user->forceFill(['preferences' => [...($user->preferences ?? []), 'cluster_id' => $cluster]])->save();

        return back();
    }
}
