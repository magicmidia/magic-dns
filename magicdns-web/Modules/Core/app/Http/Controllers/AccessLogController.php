<?php

declare(strict_types=1);

namespace Modules\Core\Http\Controllers;

use App\Models\User;
use Illuminate\Database\Query\Builder;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\DB;
use Illuminate\Validation\Rule;
use Inertia\Inertia;
use Inertia\Response;
use Modules\Core\Enums\LoginEventType;
use Modules\Core\Support\LoginEvents;
use Symfony\Component\HttpFoundation\StreamedResponse;

/**
 * "Acessos ao painel" tab of the access log (docs/16 C22, M-ACESSOS): login_events with filters and CSV export.
 */
final class AccessLogController
{
    public function index(Request $request): Response
    {
        $filters = self::filters($request);
        $page = self::query($filters)->orderByDesc('created_at')->orderByDesc('id')->cursorPaginate(PreferencesController::rowsPerPage($request->user()))->withQueryString();

        return Inertia::render('Core::AccessLog', [
            'events' => collect($page->items())->map(fn (object $row): array => LoginEvents::present($row))->values(),
            'nextCursor' => $page->nextCursor()?->encode(),
            'filters' => $filters,
            'eventTypes' => array_column(LoginEventType::cases(), 'value'),
            'users' => User::query()->orderBy('name')->get(['id', 'name'])->map(fn (User $u): array => ['id' => $u->id, 'name' => $u->name]),
        ]);
    }

    public function export(Request $request): StreamedResponse
    {
        $filters = self::filters($request);
        /** @var User $user */
        $user = $request->user();
        LoginEvents::record(LoginEventType::Export, $user, true);

        return response()->streamDownload(function () use ($filters): void {
            $out = fopen('php://output', 'wb');
            fputcsv($out, ['created_at', 'email', 'event', 'result', 'ip', 'network', 'country', 'user_agent'], escape: '');
            self::query($filters)->orderByDesc('created_at')->orderByDesc('id')->lazy(500)->each(function (object $row) use ($out): void {
                $e = LoginEvents::present($row);
                fputcsv($out, [$e['created_at'], $e['email'], $e['event'], $e['result'], $e['ip'], $e['network'], $e['country'], $e['user_agent']], escape: '');
            });
            fclose($out);
        }, 'access-log-'.now()->format('Ymd-His').'.csv', ['Content-Type' => 'text/csv']);
    }

    /**
     * @return array{user_id: string|null, event: string|null, result: string|null, q: string|null, from: string|null, to: string|null}
     */
    private static function filters(Request $request): array
    {
        $data = $request->validate([
            'user_id' => ['nullable', 'string', 'size:26'],
            'event' => ['nullable', Rule::enum(LoginEventType::class)],
            'result' => ['nullable', Rule::in(['success', 'failure'])],
            'q' => ['nullable', 'string', 'max:200'],
            'from' => ['nullable', 'date'],
            'to' => ['nullable', 'date'],
        ]);

        return [
            'user_id' => $data['user_id'] ?? null, 'event' => $data['event'] ?? null, 'result' => $data['result'] ?? null,
            'q' => $data['q'] ?? null, 'from' => $data['from'] ?? null, 'to' => $data['to'] ?? null,
        ];
    }

    /**
     * @param  array{user_id: string|null, event: string|null, result: string|null, q: string|null, from: string|null, to: string|null}  $f
     */
    private static function query(array $f): Builder
    {
        return DB::table('login_events')
            ->when($f['user_id'], fn (Builder $q, string $v) => $q->where('user_id', $v))
            ->when($f['event'], fn (Builder $q, string $v) => $q->where('event', $v))
            ->when($f['result'], fn (Builder $q, string $v) => $q->where('result', $v))
            ->when($f['from'], fn (Builder $q, string $v) => $q->where('created_at', '>=', $v))
            ->when($f['to'], fn (Builder $q, string $v) => $q->where('created_at', '<=', $v))
            // Portable case-insensitive match (docs/16 §8.2: no ILIKE).
            ->when($f['q'], fn (Builder $q, string $v) => $q->where(fn (Builder $w) => $w
                ->whereRaw('LOWER(email) LIKE ?', ['%'.mb_strtolower($v).'%'])
                ->orWhere('ip', $v)));
    }
}
