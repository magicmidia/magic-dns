<?php

declare(strict_types=1);

namespace Modules\Core\Http\Controllers;

use App\Models\User;
use Illuminate\Http\Request;
use Inertia\Inertia;
use Inertia\Response;
use Modules\Core\Http\Resources\ActivityResource;
use Modules\Core\Support\AuditLog;

/**
 * Audit page (docs/14 §5): activity log browser, users.manage only.
 */
final class AuditController
{
    public function index(Request $request): Response
    {
        $entries = AuditLog::paginate($request, 25);

        return Inertia::render('Core::Audit', [
            'entries' => ActivityResource::collection($entries),
            'filters' => (object) $request->query('filter', []),
            'users' => User::query()->orderBy('name')->get(['id', 'name'])->map(fn (User $u): array => ['id' => $u->id, 'name' => $u->name]),
            'subjectTypes' => array_values(array_unique(array_map(class_basename(...), AuditLog::subjectTypes()))),
        ]);
    }
}
