<?php

declare(strict_types=1);

namespace Modules\Zones\Http\Controllers;

use Illuminate\Http\JsonResponse;
use Illuminate\Http\RedirectResponse;
use Illuminate\Http\Request;
use Illuminate\Validation\Rule;
use Inertia\Inertia;
use Modules\Core\Settings\GeneralSettings;
use Modules\Zones\Actions\ImportZoneAction;
use Modules\Zones\Actions\PublishZoneAction;
use Modules\Zones\Actions\RollbackZoneAction;
use Modules\Zones\Models\Zone;
use Modules\Zones\Support\AxfrSource;
use Modules\Zones\Support\RevisionDiff;
use Modules\Zones\Support\ZoneFile;
use Symfony\Component\HttpFoundation\Response;

/**
 * Zone page history (diff + rollback) and import/export (docs/14 §2 and §4). The static helpers are shared with
 * the API v1 controller.
 *
 * @phpstan-import-type Diff from RevisionDiff
 */
final class ZoneHistoryController
{
    private const MAX_IMPORT_BYTES = 5_000_000;

    /**
     * `GET /zones/{zone}/revisions/{serial}/diff?against=` (JSON): what restoring {serial} changes in `against`
     * (default: the latest revision).
     */
    public function diff(Zone $zone, int $serial, Request $request): JsonResponse
    {
        ['serial' => $serial, 'against' => $against, 'diff' => $diff] = self::diffOf($zone, $serial, $request);

        return response()->json(['data' => ['serial' => $serial, 'against' => $against, ...$diff]]);
    }

    public function rollback(Zone $zone, Request $request, RollbackZoneAction $rollback): RedirectResponse
    {
        $serial = self::serialInput($request);
        $revision = $rollback->handle($zone, $serial, $request->user()?->getKey());

        return back()->with('success', __('Revision :serial restored as :new.', ['serial' => (string) $serial, 'new' => (string) $revision->serial]));
    }

    /**
     * `dry_run` (default) flashes the preview; otherwise applies and publishes.
     */
    public function import(Zone $zone, Request $request, ImportZoneAction $import): RedirectResponse
    {
        $input = self::importInput($request);
        $result = $import->handle($zone, $input['format'], $input['content'], $input['dry_run'], $request->user()?->getKey(), options: $input['options']);

        if ($input['dry_run']) {
            Inertia::flash('importPreview', $result);

            return back();
        }

        return back()->with('success', __('Import applied: serial :serial.', ['serial' => (string) $result['serial']]));
    }

    /**
     * "Import as new zone" on the zone list.
     */
    public function importNew(Request $request, ImportZoneAction $import): RedirectResponse
    {
        $input = self::importInput($request);
        $result = $import->handle(null, $input['format'], $input['content'], $input['dry_run'], $request->user()?->getKey(), $input['name'], $input['view'], $input['options']);

        if ($input['dry_run']) {
            Inertia::flash('importPreview', $result);

            return back();
        }

        return to_route('zones.show', (string) $result['zone_id'])->with('success', __('Zone imported.'));
    }

    public function export(Zone $zone, Request $request): Response
    {
        $format = self::formatInput($request);
        $extension = ['bind' => 'zone', 'json' => 'json', 'yaml' => 'yaml'][$format];

        return response(self::exportText($zone, $format), 200, [
            'Content-Type' => $format === 'json' ? 'application/json' : 'text/plain; charset=utf-8',
            'Content-Disposition' => 'attachment; filename="'.rtrim($zone->name, '.').".{$extension}\"",
        ]);
    }

    /**
     * @return array{serial: int, against: int, diff: Diff}
     */
    public static function diffOf(Zone $zone, int $serial, Request $request): array
    {
        $against = $request->validate(['against' => ['nullable', 'integer', 'min:0']])['against'] ?? null;
        $target = $zone->revisions()->where('serial', $serial)->firstOrFail();
        $base = $against === null ? $zone->revisions()->latest('serial')->firstOrFail() : $zone->revisions()->where('serial', (int) $against)->firstOrFail();

        return ['serial' => $serial, 'against' => $base->serial, 'diff' => RevisionDiff::compare($base->snapshot, $target->snapshot)];
    }

    public static function serialInput(Request $request): int
    {
        return (int) $request->validate(['serial' => ['required', 'integer', 'min:0']])['serial'];
    }

    public static function formatInput(Request $request): string
    {
        return (string) ($request->validate(['format' => ['sometimes', Rule::in(ZoneFile::FORMATS)]])['format'] ?? 'bind');
    }

    /**
     * `{format, content, dry_run?=true, name?, view?}` — dry run unless explicitly false ("always preview").
     * docs/16 C34: `format = axfr` reads the zone from `server` (host[:port]) by AXFR, zone `axfr_zone` (default: the
     * target zone or `name`), signed with `tsig_key` (ULID or name of a TSIG key) when given; then imports it as BIND.
     * `replace` (default true) and `skip_soa_ns` (default false): ImportZoneAction options.
     *
     * @return array{format: string, content: string, dry_run: bool, name: string|null, view: string|null, options: array{replace: bool, skip_soa_ns: bool}}
     */
    public static function importInput(Request $request): array
    {
        $data = $request->validate([
            'format' => ['required', Rule::in([...ZoneFile::FORMATS, 'axfr'])],
            'content' => ['required_unless:format,axfr', 'nullable', 'string', 'max:'.self::MAX_IMPORT_BYTES],
            'dry_run' => ['sometimes', 'boolean'],
            'name' => ['nullable', 'string', 'max:253'],
            'view' => ['nullable', 'string', 'max:80'],
            'server' => ['required_if:format,axfr', 'nullable', 'string', 'max:261'],
            'axfr_zone' => ['nullable', 'string', 'max:253'],
            'tsig_key' => ['nullable', 'string', 'max:255'],
            'replace' => ['sometimes', 'boolean'],
            'skip_soa_ns' => ['sometimes', 'boolean'],
        ]);

        $format = $data['format'];
        $content = (string) ($data['content'] ?? '');
        if ($format === 'axfr') {
            $zone = $request->route('zone');
            $origin = (string) ($data['axfr_zone'] ?? ($zone instanceof Zone ? $zone->name : ($data['name'] ?? '')));
            $content = app(AxfrSource::class)->fetch((string) $data['server'], $origin, $data['tsig_key'] ?? null);
            $format = 'bind';
        }

        return [
            'format' => $format,
            'content' => $content,
            'dry_run' => (bool) ($data['dry_run'] ?? true),
            'name' => $data['name'] ?? null,
            'view' => $data['view'] ?? null,
            'options' => ['replace' => (bool) ($data['replace'] ?? true), 'skip_soa_ns' => (bool) ($data['skip_soa_ns'] ?? false)],
        ];
    }

    public static function exportText(Zone $zone, string $format): string
    {
        $snapshot = app(PublishZoneAction::class)->snapshot($zone);

        return ZoneFile::export($format, [
            'name' => $zone->name,
            'soa' => $snapshot['soa'],
            'records' => $snapshot['records'],
        ], app(GeneralSettings::class)->default_ttl);
    }
}
