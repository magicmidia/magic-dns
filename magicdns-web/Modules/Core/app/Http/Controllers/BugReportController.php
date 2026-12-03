<?php

declare(strict_types=1);

namespace Modules\Core\Http\Controllers;

use App\Models\User;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Str;
use Illuminate\Validation\Rule;
use Modules\Core\Support\IssueTracker;

/**
 * "Report a problem" (docs/16 C40, decision 8-12): the report is kept locally and, when MAGICDNS_ISSUE_TRACKER_URL
 * is set, the response carries a pre-filled issue URL that the browser opens. The server never calls the tracker.
 */
final class BugReportController
{
    public const array KINDS = ['bug', 'ui', 'performance', 'docs', 'other'];

    public const array SEVERITIES = ['low', 'medium', 'high', 'critical'];

    public function index(Request $request): JsonResponse
    {
        return response()->json([
            'data' => DB::table('bug_reports')->where('user_id', $request->user()?->getKey())
                ->orderByDesc('created_at')->limit(20)->get(['id', 'title', 'kind', 'severity', 'status', 'created_at']),
            'issue_tracker' => IssueTracker::enabled(),
        ]);
    }

    public function store(Request $request): JsonResponse
    {
        $data = $request->validate([
            'title' => ['required', 'string', 'max:200'],
            'kind' => ['required', Rule::in(self::KINDS)],
            'severity' => ['required', Rule::in(self::SEVERITIES)],
            'description' => ['required', 'string', 'max:10000'],
            // "incluir dados técnicos": shown to the user before sending; only these keys are kept.
            'context' => ['nullable', 'array:route,browser,viewport,locale'],
            'context.*' => ['nullable', 'string', 'max:500'],
        ]);
        /** @var User $user */
        $user = $request->user();
        $context = $data['context'] ?? null;
        if ($context !== null) {
            $context['version'] = (string) config('app.version');
        }

        $id = strtolower((string) Str::ulid());
        DB::table('bug_reports')->insert([
            'id' => $id, 'user_id' => $user->getKey(), 'title' => $data['title'], 'kind' => $data['kind'],
            'severity' => $data['severity'], 'description' => $data['description'],
            'context' => $context === null ? null : json_encode($context, JSON_THROW_ON_ERROR),
            'status' => 'open', 'created_at' => now(), 'updated_at' => now(),
        ]);

        return response()->json([
            'id' => $id,
            'issue_url' => IssueTracker::url($data['title'], self::body($data, $context)),
            // Copyable text when no tracker is configured.
            'text' => self::body($data, $context),
        ], 201);
    }

    /**
     * Issue body in Markdown: no user name, e-mail or IP is included.
     *
     * @param  array<string, mixed>  $data
     * @param  array<string, string|null>|null  $context
     */
    private static function body(array $data, ?array $context): string
    {
        $lines = ['**Kind:** '.$data['kind'], '**Severity:** '.$data['severity'], '', (string) $data['description']];
        if ($context !== null) {
            $lines[] = '';
            $lines[] = '<details><summary>Technical data</summary>';
            $lines[] = '';
            foreach ($context as $key => $value) {
                $lines[] = "- {$key}: ".($value ?? '—');
            }
            $lines[] = '';
            $lines[] = '</details>';
        }

        return implode("\n", $lines);
    }
}
