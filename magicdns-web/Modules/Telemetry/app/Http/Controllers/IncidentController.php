<?php

declare(strict_types=1);

namespace Modules\Telemetry\Http\Controllers;

use Illuminate\Database\Eloquent\Builder;
use Illuminate\Http\RedirectResponse;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Gate;
use Inertia\Inertia;
use Inertia\Response;
use Modules\Core\Contracts\ClusterScope;
use Modules\Core\Enums\Permission;
use Modules\Nodes\Contracts\NodeCommands;
use Modules\Telemetry\Actions\AcknowledgeIncidentAction;
use Modules\Telemetry\Actions\ResolveIncidentAction;
use Modules\Telemetry\Enums\IncidentCategory;
use Modules\Telemetry\Enums\IncidentEventType;
use Modules\Telemetry\Enums\Severity;
use Modules\Telemetry\Http\Resources\IncidentResource;
use Modules\Telemetry\Models\Incident;

/**
 * Tela 6 (docs/04): split view — queue (status/severity filters) + the selected incident.
 */
final class IncidentController
{
    private const array STATUSES = ['open', 'acknowledged', 'resolved'];

    public function index(Request $request, ClusterScope $clusters): Response
    {
        // Global cluster filter (docs/16 C14): incidents of the selected cluster's nodes.
        $requested = $request->query('cluster');
        $nodeIds = $clusters->nodeIds($clusters->selected($request->user(), is_string($requested) ? $requested : null));
        $status = in_array($request->query('status'), [...self::STATUSES, 'all'], true) ? (string) $request->query('status') : 'active';
        $severity = Severity::tryFrom((string) $request->query('severity', ''));
        $category = IncidentCategory::tryFrom((string) $request->query('category', ''));

        $incidents = Incident::query()->withNames()
            ->when($nodeIds !== null, fn (Builder $q) => $q->whereIn('incidents.node_id', (array) $nodeIds))
            ->when($status === 'active', fn (Builder $q) => $q->whereIn('status', ['open', 'acknowledged']))
            ->when(in_array($status, self::STATUSES, true), fn (Builder $q) => $q->where('status', $status))
            ->when($severity !== null, fn (Builder $q) => $q->where('severity', $severity))
            ->when($category !== null, fn (Builder $q) => $q->where('category', $category))
            ->orderByRaw("CASE status WHEN 'open' THEN 0 WHEN 'acknowledged' THEN 1 ELSE 2 END")
            ->orderByRaw("CASE severity WHEN 'crit' THEN 0 WHEN 'warn' THEN 1 ELSE 2 END")
            ->latest()
            ->limit(200)
            ->get();

        $selectedId = (string) $request->query('selected', '');
        $selected = $selectedId === '' ? null : self::detail($selectedId);

        return Inertia::render('Telemetry::Incidents', [
            'incidents' => IncidentResource::collection($incidents)->resolve($request),
            'selected' => $selected === null ? null : IncidentResource::make($selected)->resolve($request),
            'filters' => ['status' => $status, 'severity' => $severity?->value, 'category' => $category?->value],
            'categories' => array_column(IncidentCategory::cases(), 'value'),
            'can' => [
                'manage' => $request->user()?->can(Permission::IncidentsManage->value) ?? false,
                'nodes' => $request->user()?->can(Permission::NodesManage->value) ?? false,
                'alerting' => $request->user()?->can(Permission::NotificationsManage->value) ?? false,
            ],
        ]);
    }

    /**
     * Command Palette "open latest incident": the newest unresolved one (else the newest), selected in the queue.
     */
    public function latest(): RedirectResponse
    {
        $id = Incident::query()->whereIn('status', ['open', 'acknowledged'])->latest()->value('id')
            ?? Incident::query()->latest()->value('id');

        return redirect()->route('telemetry.incidents', $id === null ? [] : ['status' => 'all', 'selected' => $id]);
    }

    public static function detail(string $id): ?Incident
    {
        return Incident::query()->withNames()->with(['events' => fn ($q) => $q
            ->leftJoin('users', 'users.id', '=', 'incident_events.user_id')
            ->select('incident_events.*', 'users.name as user_name'),
        ])->find(strtolower($id));
    }

    public function acknowledge(Request $request, Incident $incident, AcknowledgeIncidentAction $ack): RedirectResponse
    {
        $ack->handle($incident, (string) $request->user()?->getKey());

        return back()->with('success', __('Incident acknowledged.'));
    }

    public function resolve(Request $request, Incident $incident, ResolveIncidentAction $resolve): RedirectResponse
    {
        $note = $request->validate(['note' => ['nullable', 'string', 'max:2000']])['note'] ?? null;
        $resolve->handle($incident, (string) $request->user()?->getKey(), $note);

        return back()->with('success', __('Incident resolved.'));
    }

    public function comment(Request $request, Incident $incident): RedirectResponse
    {
        $message = $request->validate(['message' => ['required', 'string', 'max:2000']])['message'];
        $incident->record(IncidentEventType::Comment, trim($message), (string) $request->user()?->getKey());

        return back();
    }

    /**
     * Quick actions on the incident's node through the Nodes module contract; recorded on the timeline.
     */
    public function nodeAction(Request $request, Incident $incident, string $action, NodeCommands $nodes): RedirectResponse
    {
        // Isolating/resyncing a node is a node operation: needs nodes.manage on that node on top of incidents.manage.
        Gate::authorize(Permission::NodesManage->value);
        abort_if($incident->node_id === null, 422, __('This incident has no node.'));
        $user = $request->user();
        abort_if($user === null, 403);

        if ($action === 'isolate') {
            // The timeline entry ("Node isolated: <reason>") comes from the NodeIsolatedEvent listener, on every open incident of the node.
            $reason = $request->validate(['reason' => ['nullable', 'string', 'max:255']])['reason'] ?? null;
            $nodes->isolate($incident->node_id, $user, $reason);

            return back()->with('success', __('Node isolated.'));
        }

        $nodes->resync($incident->node_id, $user);
        $message = __('Resynchronization requested.');
        $incident->record(IncidentEventType::Action, $message, (string) $user->getKey());

        return back()->with('success', $message);
    }
}
