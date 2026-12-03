<?php

declare(strict_types=1);

namespace Modules\Core\Http\Controllers;

use App\Models\User;
use Illuminate\Http\RedirectResponse;
use Illuminate\Http\Request;
use Inertia\Inertia;
use Inertia\Response;
use Modules\Core\Enums\Permission;
use Modules\Core\Http\Resources\ActivityResource;
use Modules\Core\Models\Activity;
use Modules\Core\Support\AuditChain;
use Modules\Core\Support\AuditLog;
use Symfony\Component\HttpFoundation\StreamedResponse;

/**
 * Audit page (docs/14 §5, M-ACESSOS): activity log browser, chain badge and CSV export, audit.view only.
 */
final class AuditController
{
    public function index(Request $request): Response
    {
        $entries = AuditLog::paginate($request, PreferencesController::rowsPerPage($request->user()));

        return Inertia::render('Core::Audit', [
            'entries' => ActivityResource::collection($entries),
            'filters' => (object) $request->query('filter', []),
            'users' => User::query()->orderBy('name')->get(['id', 'name'])->map(fn (User $u): array => ['id' => $u->id, 'name' => $u->name]),
            'subjectTypes' => array_values(array_unique(array_map(class_basename(...), AuditLog::subjectTypes()))),
            'chain' => AuditChain::status(),
        ]);
    }

    /**
     * "Verificar agora": verifies the whole chain on demand and refreshes the cached badge (Auditoria, Logs e retenção).
     */
    public function verify(Request $request): RedirectResponse
    {
        abort_unless($request->user()?->canAny([Permission::AuditView->value, Permission::SettingsManage->value]), 403);

        $status = AuditChain::remember(AuditChain::verify());

        return $status['ok']
            ? back()->with('success', __('Chain intact'))
            : back()->with('error', __('Chain broken in :count rows', ['count' => $status['broken']]));
    }

    /**
     * Same filters as the page, every matching row (who, action, target, before → after, IP).
     */
    public function export(Request $request): StreamedResponse
    {
        $query = AuditLog::query($request);
        activity()->withProperties(['filters' => $request->query('filter', [])])->log('audit exported');

        return response()->streamDownload(function () use ($query): void {
            $out = fopen('php://output', 'wb');
            fputcsv($out, ['created_at', 'user', 'action', 'event', 'subject_type', 'subject_id', 'changes', 'ip'], escape: '');
            $query->lazy(500)->each(function (Activity $a) use ($out): void {
                fputcsv($out, [
                    $a->created_at?->toIso8601String(), $a->causer?->getAttribute('name'), $a->description, $a->event,
                    $a->subject_type === null ? null : class_basename($a->subject_type), $a->subject_id,
                    json_encode(AuditLog::changes($a), JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE),
                    $a->properties?->get('ip'),
                ], escape: '');
            });
            fclose($out);
        }, 'audit-'.now()->format('Ymd-His').'.csv', ['Content-Type' => 'text/csv']);
    }
}
