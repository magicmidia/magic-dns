<?php

declare(strict_types=1);

namespace Modules\Filtering\Actions;

use Illuminate\Support\Facades\DB;
use Illuminate\Validation\ValidationException;
use Modules\Filtering\Data\BlocklistData;
use Modules\Filtering\Enums\BlocklistFormat;
use Modules\Filtering\Jobs\FetchBlocklistJob;
use Modules\Filtering\Models\Blocklist;
use Modules\Filtering\Support\FilterDomain;
use Modules\Filtering\Validators\FilterValidator;

/**
 * Creates/updates a blocklist (or adds a curated catalog entry, disabled), recompiles the bundle and
 * queues a download when the enabled list has no content yet or its source changed.
 */
final readonly class SaveBlocklistAction
{
    public function __construct(
        private FilterValidator $validator,
        private CompileFilterBundleAction $compile,
    ) {}

    public function handle(BlocklistData $data, ?Blocklist $blocklist = null): Blocklist
    {
        $source = $data->source === 'axfr' ? $this->axfrSource($data) : [
            'source' => 'url',
            'source_url' => $this->validator->url((string) $data->source_url)
                ?? throw ValidationException::withMessages(['source_url' => __('Use an http:// or https:// URL.')]),
            'format' => $data->format, 'axfr_server' => null, 'axfr_zone' => null, 'axfr_tsig_key_id' => null,
        ];

        $blocklist ??= new Blocklist;
        $blocklist->fill([
            ...$source,
            'name' => trim($data->name),
            'enabled' => $data->enabled,
            'refresh_interval_minutes' => $data->refresh_interval_minutes,
            'action' => $data->action,
        ]);
        $sourceChanged = $blocklist->isDirty(['source', 'source_url', 'format', 'axfr_server', 'axfr_zone', 'axfr_tsig_key_id']);

        return $this->save($blocklist, $sourceChanged);
    }

    /**
     * RPZ zone read by AXFR (docs/16 C37): the zone file is normalized as `rpz`; the transfer runs in FetchBlocklistJob.
     *
     * @return array<string, mixed>
     *
     * @throws ValidationException
     */
    private function axfrSource(BlocklistData $data): array
    {
        $server = trim((string) $data->axfr_server);
        $zone = FilterDomain::normalize(rtrim(trim((string) $data->axfr_zone), '.'));
        $errors = array_filter([
            'axfr_server' => preg_match('/^(\[[0-9a-f:.]+\]|[0-9a-z.:_-]+)(:\d{1,5})?$/i', $server) === 1 ? null : __('Use host, host:port or [IPv6]:port.'),
            'axfr_zone' => $zone === null ? __('Invalid zone name.') : null,
            // shortcut: reads Zones' tsig_keys directly (existence only; the secret goes through AxfrZoneSource).
            'axfr_tsig_key_id' => $data->axfr_tsig_key_id !== null && ! DB::table('tsig_keys')->where('id', $data->axfr_tsig_key_id)->exists()
                ? __('Unknown TSIG key.') : null,
        ]);
        if ($errors !== []) {
            throw ValidationException::withMessages($errors);
        }

        return [
            'source' => 'axfr', 'source_url' => null, 'format' => BlocklistFormat::Rpz,
            'axfr_server' => $server, 'axfr_zone' => $zone.'.', 'axfr_tsig_key_id' => $data->axfr_tsig_key_id,
        ];
    }

    /**
     * One-click catalog entry (config filtering.catalog), disabled until the user enables it. Idempotent per key.
     */
    public function fromCatalog(string $key): Blocklist
    {
        /** @var array{name: string, format: string, source_url: string}|null $entry */
        $entry = config('filtering.catalog.'.$key);
        if (! is_array($entry)) {
            throw ValidationException::withMessages(['catalog_key' => __('Unknown catalog entry.')]);
        }

        return Blocklist::query()->firstOrCreate(['catalog_key' => $key], [
            'name' => $entry['name'],
            'source_url' => $entry['source_url'],
            'format' => BlocklistFormat::from($entry['format']),
            'enabled' => false,
        ]);
    }

    public function setEnabled(Blocklist $blocklist, bool $enabled): Blocklist
    {
        $blocklist->enabled = $enabled;

        return $this->save($blocklist, false);
    }

    private function save(Blocklist $blocklist, bool $sourceChanged): Blocklist
    {
        DB::transaction(function () use ($blocklist): void {
            $blocklist->save();
            $this->compile->handle();
        });

        if ($blocklist->enabled && ($sourceChanged || $blocklist->checksum_sha256 === null)) {
            // A new source invalidates the validators (ETag/Last-Modified) of the old one.
            FetchBlocklistJob::dispatch($blocklist->id, force: $sourceChanged);
        }

        return $blocklist->refresh();
    }
}
