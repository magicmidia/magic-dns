<?php

declare(strict_types=1);

namespace Modules\Zones\Actions;

use App\Models\User;
use Illuminate\Support\Facades\DB;
use Illuminate\Validation\ValidationException;
use Modules\Core\Enums\Permission;
use Modules\Core\Support\Notifier;
use Modules\Zones\Models\Zone;
use Modules\Zones\Models\ZoneChangeRequest;
use Modules\Zones\Models\ZoneRevision;
use Modules\Zones\Settings\ZoneDefaultsSettings;
use Modules\Zones\Support\RecordReplacer;
use Modules\Zones\Support\RevisionDiff;
use Symfony\Component\HttpKernel\Exception\HttpException;

/**
 * Two-step publication (docs/16 C34). On a zone that publishes manually the records table is the draft: `pending()`
 * diffs it against the last revision, `publish()` puts it out (one revision) or — critical zone with approval on —
 * files a ZoneChangeRequest that another user approves (`approve()`), and `discard()` puts the published records back.
 *
 * @phpstan-import-type Diff from RevisionDiff
 */
final readonly class PublishPendingChangesAction
{
    public function __construct(private PublishZoneAction $publish, private RecordReplacer $replacer) {}

    /**
     * @return Diff
     */
    public function pending(Zone $zone): array
    {
        return RevisionDiff::compare(
            ['records' => PublishZoneAction::publishedRecords($zone)],
            ['records' => $this->publish->snapshot($zone)['records']],
        );
    }

    /**
     * @throws ValidationException nothing pending
     */
    public function publish(Zone $zone, User $actor, ?string $comment = null): ZoneRevision|ZoneChangeRequest
    {
        return DB::transaction(function () use ($zone, $actor, $comment): ZoneRevision|ZoneChangeRequest {
            $zone = Zone::query()->lockForUpdate()->findOrFail($zone->id);
            $diff = $this->pending($zone);
            if ($diff['records'] === []) {
                throw ValidationException::withMessages(['zone' => __('There are no pending changes.')]);
            }
            $records = $this->publish->snapshot($zone)['records'];

            if ($zone->critical && app(ZoneDefaultsSettings::class)->require_approval) {
                // One open request per zone: a newer one supersedes it.
                $zone->changeRequests()->where('status', 'pending')
                    ->update(['status' => 'cancelled', 'decided_at' => now(), 'decided_by' => $actor->getKey()]);
                $request = ZoneChangeRequest::query()->create([
                    'zone_id' => $zone->id, 'requested_by' => $actor->getKey(), 'status' => 'pending',
                    'base_records' => PublishZoneAction::publishedRecords($zone), 'records' => $records,
                    'diff' => $diff, 'comment' => $comment,
                ]);
                activity()->performedOn($zone)->causedBy($actor)->withProperties(['request_id' => $request->id])->log('zone change requested');
                // "Approval requests" (docs/16 C28/C39): to the other zones.manage holders that keep it on.
                // shortcut: global zones.manage only; team-scoped approvers of the zone are not notified.
                Notifier::send('approval_request', __('Approval requested: :zone', ['zone' => rtrim($zone->name, '.')]),
                    __(':user asks to publish :count change(s).', ['user' => $actor->name, 'count' => (string) count($diff['records'])]),
                    url('/zones/'.$zone->id), subject: $request->id, audience: null,
                    users: User::permission(Permission::ZonesManage->value)->whereKeyNot($actor->getKey())->get()->all());

                return $request;
            }

            return $this->publish->handle($zone, $actor->getKey(), records: $records);
        });
    }

    /**
     * The author never approves their own request; a request made against records published since is refused.
     *
     * @throws HttpException 403 own request
     * @throws ValidationException not pending or outdated
     */
    public function approve(ZoneChangeRequest $request, User $actor): ZoneRevision
    {
        return DB::transaction(function () use ($request, $actor): ZoneRevision {
            $zone = Zone::query()->lockForUpdate()->findOrFail($request->zone_id);
            $request = $this->open($request, $actor);
            if (self::canonical(PublishZoneAction::publishedRecords($zone)) !== self::canonical($request->base_records)) {
                $request->fill(['status' => 'cancelled', 'decided_at' => now(), 'decided_by' => $actor->getKey()])->save();

                throw ValidationException::withMessages(['request' => __('The zone was published after this request; request it again.')]);
            }

            $revision = $this->publish->handle($zone, $actor->getKey(), records: $request->records);
            $request->fill(['status' => 'approved', 'decided_at' => now(), 'decided_by' => $actor->getKey()])->save();
            activity()->performedOn($zone)->causedBy($actor)->withProperties(['request_id' => $request->id, 'serial' => $revision->serial])->log('zone change approved');

            return $revision;
        });
    }

    public function reject(ZoneChangeRequest $request, User $actor, ?string $comment = null): void
    {
        DB::transaction(function () use ($request, $actor, $comment): void {
            $request = $this->open($request, $actor, allowAuthor: true);
            $request->fill([
                // The author withdrawing their own request = cancelled; anyone else = rejected.
                'status' => $request->requested_by === $actor->getKey() ? 'cancelled' : 'rejected',
                'decided_at' => now(), 'decided_by' => $actor->getKey(),
                'comment' => $comment ?? $request->comment,
            ])->save();
            activity()->performedOn($request->zone)->causedBy($actor)->withProperties(['request_id' => $request->id])->log('zone change '.$request->status);
        });
    }

    /**
     * Draft back to the published records (no revision).
     */
    public function discard(Zone $zone, ?string $actorId = null): void
    {
        DB::transaction(function () use ($zone, $actorId): void {
            $zone = Zone::query()->lockForUpdate()->findOrFail($zone->id);
            $this->replacer->replace($zone, array_map(fn (array $r): array => [
                'name' => (string) $r['name'], 'type' => (string) $r['type'], 'content' => (string) $r['content'],
                'ttl' => (int) $r['ttl'], 'priority' => isset($r['priority']) ? (int) $r['priority'] : null,
            ], PublishZoneAction::publishedRecords($zone)), $actorId);
            activity()->performedOn($zone)->log('zone pending changes discarded');
        });
    }

    private function open(ZoneChangeRequest $request, User $actor, bool $allowAuthor = false): ZoneChangeRequest
    {
        $request = ZoneChangeRequest::query()->lockForUpdate()->findOrFail($request->id);
        if ($request->status !== 'pending') {
            throw ValidationException::withMessages(['request' => __('This request is no longer pending.')]);
        }
        if (! $allowAuthor && $request->requested_by === $actor->getKey()) {
            throw new HttpException(403, __('The author cannot approve their own request.'));
        }

        return $request;
    }

    /**
     * @param  list<array<string, mixed>>  $records
     * @return list<string>
     */
    private static function canonical(array $records): array
    {
        $out = array_map(fn (array $r): string => json_encode([
            (string) $r['name'], (string) $r['type'], strtolower((string) $r['content']), (int) $r['ttl'], isset($r['priority']) ? (int) $r['priority'] : null,
        ], JSON_THROW_ON_ERROR), $records);
        sort($out);

        return $out;
    }
}
