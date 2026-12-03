<?php

declare(strict_types=1);

namespace Modules\Zones\Http\Controllers;

use App\Models\User;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\RedirectResponse;
use Illuminate\Http\Request;
use Modules\Zones\Actions\PublishPendingChangesAction;
use Modules\Zones\Models\Zone;
use Modules\Zones\Models\ZoneChangeRequest;
use Modules\Zones\Models\ZoneRevision;

/**
 * Two-step publication and approval of critical zones (docs/16 C34), Web and API v1.
 */
final class ZonePublicationController
{
    /**
     * Pending diff and open request of a zone (zone page props and `GET /zones/{zone}/pending`).
     *
     * @return array<string, mixed>
     */
    public static function state(Zone $zone, PublishPendingChangesAction $action): array
    {
        $request = ZoneChangeRequest::query()->where('zone_id', $zone->id)->where('status', 'pending')->latest()->first();

        return [
            'publish_mode' => $zone->publish_mode,
            'critical' => $zone->critical,
            'manual' => $zone->publishesManually(),
            'pending' => $zone->publishesManually() ? $action->pending($zone) : null,
            'change_request' => $request?->summary(),
        ];
    }

    public function publish(Zone $zone, Request $request, PublishPendingChangesAction $action): RedirectResponse
    {
        $result = $action->publish($zone, self::user($request), self::comment($request));

        return back()->with('success', $result instanceof ZoneRevision ? __('Changes published.') : __('Approval requested.'));
    }

    public function discard(Zone $zone, Request $request, PublishPendingChangesAction $action): RedirectResponse
    {
        $action->discard($zone, $request->user()?->getKey());

        return back()->with('success', __('Pending changes discarded.'));
    }

    public function approve(Zone $zone, ZoneChangeRequest $changeRequest, Request $request, PublishPendingChangesAction $action): RedirectResponse
    {
        $action->approve($changeRequest, self::user($request));

        return back()->with('success', __('Change approved and published.'));
    }

    public function reject(Zone $zone, ZoneChangeRequest $changeRequest, Request $request, PublishPendingChangesAction $action): RedirectResponse
    {
        $action->reject($changeRequest, self::user($request), self::comment($request));

        return back()->with('success', __('Change request closed.'));
    }

    public function apiState(Zone $zone, PublishPendingChangesAction $action): JsonResponse
    {
        return response()->json(['data' => self::state($zone, $action)]);
    }

    public function apiPublish(Zone $zone, Request $request, PublishPendingChangesAction $action): JsonResponse
    {
        $result = $action->publish($zone, self::user($request), self::comment($request));

        return $result instanceof ZoneRevision
            ? response()->json(['data' => ['serial' => $result->serial]])
            : response()->json(['data' => ['change_request' => $result->summary()]], 202);
    }

    public function apiDiscard(Zone $zone, Request $request, PublishPendingChangesAction $action): JsonResponse
    {
        $action->discard($zone, $request->user()?->getKey());

        return response()->json(['data' => self::state($zone->refresh(), $action)]);
    }

    public function apiApprove(Zone $zone, ZoneChangeRequest $changeRequest, Request $request, PublishPendingChangesAction $action): JsonResponse
    {
        return response()->json(['data' => ['serial' => $action->approve($changeRequest, self::user($request))->serial]]);
    }

    public function apiReject(Zone $zone, ZoneChangeRequest $changeRequest, Request $request, PublishPendingChangesAction $action): JsonResponse
    {
        $action->reject($changeRequest, self::user($request), self::comment($request));

        return response()->json(['data' => $changeRequest->refresh()->summary()]);
    }

    private static function comment(Request $request): ?string
    {
        return $request->validate(['comment' => ['nullable', 'string', 'max:500']])['comment'] ?? null;
    }

    private static function user(Request $request): User
    {
        $user = $request->user();
        abort_unless($user instanceof User, 401);

        return $user;
    }
}
