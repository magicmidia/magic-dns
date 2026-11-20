<?php

declare(strict_types=1);

namespace Modules\Filtering\Actions;

use Illuminate\Support\Facades\DB;
use Illuminate\Validation\ValidationException;
use Modules\Filtering\Data\BlocklistData;
use Modules\Filtering\Enums\BlocklistFormat;
use Modules\Filtering\Jobs\FetchBlocklistJob;
use Modules\Filtering\Models\Blocklist;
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
        $url = $this->validator->url($data->source_url);
        if ($url === null) {
            throw ValidationException::withMessages(['source_url' => __('Use an http:// or https:// URL.')]);
        }

        $blocklist ??= new Blocklist;
        $blocklist->fill([
            'name' => trim($data->name),
            'source_url' => $url,
            'format' => $data->format,
            'enabled' => $data->enabled,
            'refresh_interval_minutes' => $data->refresh_interval_minutes,
        ]);
        $sourceChanged = $blocklist->isDirty(['source_url', 'format']);

        return $this->save($blocklist, $sourceChanged);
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
