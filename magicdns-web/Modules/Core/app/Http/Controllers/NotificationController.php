<?php

declare(strict_types=1);

namespace Modules\Core\Http\Controllers;

use App\Models\User;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\RedirectResponse;
use Illuminate\Http\Request;
use Illuminate\Http\Response;
use Illuminate\Notifications\DatabaseNotification;
use Modules\Core\Support\Notifier;

/**
 * Notification center behind the bell (docs/16 C39, M-NOTIF). New entries also arrive live on the user's
 * private channel `App.Models.User.{id}` (Echo `.notification()`).
 */
final class NotificationController
{
    public function index(Request $request): JsonResponse
    {
        $filter = $request->validate(['unread' => ['sometimes', 'boolean']]);
        /** @var User $user */
        $user = $request->user();
        $page = ($filter['unread'] ?? false ? $user->unreadNotifications() : $user->notifications())->cursorPaginate(30);

        return response()->json([
            'data' => collect($page->items())->map(fn (DatabaseNotification $n): array => [
                'id' => $n->id,
                ...$n->data,
                'read_at' => $n->read_at?->toIso8601String(),
                'created_at' => $n->created_at?->toIso8601String(),
            ])->values(),
            'next_cursor' => $page->nextCursor()?->encode(),
            'unread' => $user->unreadNotifications()->count(),
        ]);
    }

    public function read(Request $request, string $id): RedirectResponse|Response
    {
        /** @var User $user */
        $user = $request->user();
        $user->notifications()->whereKey($id)->firstOrFail()->markAsRead();

        return self::done($request);
    }

    public function readAll(Request $request): RedirectResponse|Response
    {
        /** @var User $user */
        $user = $request->user();
        $user->unreadNotifications()->update(['read_at' => now()]);

        return self::done($request);
    }

    /**
     * 204 for JSON callers (the bell popover, API clients); Inertia visits go back as before.
     */
    private static function done(Request $request): RedirectResponse|Response
    {
        return $request->wantsJson() ? response()->noContent() : back();
    }

    /**
     * "Enviar teste" of Settings → Notifications: through the same path as real events (switches excepted).
     */
    public function test(Request $request): RedirectResponse
    {
        /** @var User $user */
        $user = $request->user();
        Notifier::send('test', __('Test notification'), __('Notifications are working.'), subject: 'test:'.now()->timestamp,
            audience: null, users: [$user]);

        return back()->with('success', __('Test notification sent.'));
    }
}
