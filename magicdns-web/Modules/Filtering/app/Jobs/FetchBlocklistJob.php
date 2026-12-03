<?php

declare(strict_types=1);

namespace Modules\Filtering\Jobs;

use Generator;
use Illuminate\Contracts\Queue\ShouldBeUnique;
use Illuminate\Contracts\Queue\ShouldQueue;
use Illuminate\Foundation\Queue\Queueable;
use Illuminate\Http\Client\ConnectionException;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\Facades\Log;
use Illuminate\Validation\ValidationException;
use InvalidArgumentException;
use Modules\Filtering\Actions\CompileFilterBundleAction;
use Modules\Filtering\Enums\BlocklistFormat;
use Modules\Filtering\Models\Blocklist;
use Modules\Filtering\Models\BlocklistContent;
use Modules\Filtering\Support\BlocklistNormalizer;
use Modules\Filtering\Support\PublicUrl;
use Modules\Zones\Contracts\AxfrZoneSource;
use RuntimeException;
use Throwable;

/**
 * Downloads a blocklist (conditional GET with ETag/Last-Modified, size cap), normalizes it (docs/10 §2) and,
 * when the SHA-256 changed, stores the content and recompiles the bundle in one transaction.
 * Idempotent: an unchanged list only refreshes its bookkeeping. One job per list at a time (ShouldBeUnique).
 */
final class FetchBlocklistJob implements ShouldBeUnique, ShouldQueue
{
    use Queueable;

    public int $tries = 3;

    public int $timeout = 600;

    public int $uniqueFor = 900;

    public function __construct(public string $blocklistId, public bool $force = false) {}

    public function uniqueId(): string
    {
        return $this->blocklistId;
    }

    /**
     * @return list<int>
     */
    public function backoff(): array
    {
        return [60, 300];
    }

    public function handle(BlocklistNormalizer $normalizer, CompileFilterBundleAction $compile): void
    {
        $blocklist = Blocklist::query()->find($this->blocklistId);
        if ($blocklist === null) {
            return;
        }

        if ($blocklist->source === 'axfr') {
            $this->fetchAxfr($blocklist, $normalizer, $compile);

            return;
        }

        // shortcut: entries are deduplicated in memory (~100 B each); move to an external sort if lists pass ~5M entries.
        ini_set('memory_limit', '1024M');

        $maxBytes = (int) config('filtering.fetch.max_bytes');
        $headers = [];
        if (! $this->force && $blocklist->checksum_sha256 !== null) {
            $headers = array_filter(['If-None-Match' => $blocklist->etag, 'If-Modified-Since' => $blocklist->last_modified]);
        }

        // SSRF guard: public addresses only, the connection pinned to the checked one, redirects re-checked.
        $options = [];
        if (! config('filtering.fetch.allow_private_hosts')) {
            try {
                $target = PublicUrl::resolve($blocklist->source_url);
            } catch (InvalidArgumentException $e) {
                $this->recordError($blocklist, $e->getMessage());

                return;
            }
            $ip = str_contains($target['ip'], ':') ? "[{$target['ip']}]" : $target['ip'];
            $options['curl'] = [CURLOPT_RESOLVE => ["{$target['host']}:{$target['port']}:{$ip}"]];
            $options['allow_redirects'] = [
                'max' => 3,
                'protocols' => ['http', 'https'],
                'on_redirect' => static function ($request, $response, $uri): void {
                    PublicUrl::resolve((string) $uri);
                },
            ];
        }

        $sink = (string) tempnam(sys_get_temp_dir(), 'magicdns-blocklist-');
        $tooLarge = false;

        try {
            try {
                $response = Http::withHeaders($headers)
                    ->timeout((int) config('filtering.fetch.timeout_seconds'))
                    ->connectTimeout(15)
                    ->withOptions([...$options, 'progress' => function (int $total, int $downloaded) use ($maxBytes, $sink, &$tooLarge): void {
                        // The sink holds decoded bytes: a small gzip body must not fill the disk.
                        clearstatcache(true, $sink);
                        if ($total > $maxBytes || $downloaded > $maxBytes || (int) @filesize($sink) > $maxBytes) {
                            $tooLarge = true;

                            throw new RuntimeException('size limit');
                        }
                    }])
                    ->sink($sink)
                    ->get($blocklist->source_url);
            } catch (Throwable $e) {
                // Never store raw transport errors (they would map internal hosts/ports); log them instead.
                Log::warning('blocklist download failed', ['blocklist' => $blocklist->id, 'error' => $e->getMessage()]);
                $guard = $e instanceof InvalidArgumentException ? $e : ($e->getPrevious() instanceof InvalidArgumentException ? $e->getPrevious() : null);
                $this->recordError($blocklist, match (true) {
                    $tooLarge => $this->tooLarge($maxBytes),
                    $guard !== null => $guard->getMessage(),
                    default => __('Download failed (network error).'),
                });

                // Network errors retry with backoff; the size limit would fail again.
                if ($e instanceof ConnectionException && ! $tooLarge) {
                    throw $e;
                }

                return;
            }

            if ($response->status() === 304) {
                $blocklist->forceFill(['last_fetched_at' => now(), 'last_error' => null])->save();

                return;
            }

            if (! $response->successful()) {
                $this->recordError($blocklist, __('Download failed: HTTP :status', ['status' => (string) $response->status()]));
                $response->throwIf($response->serverError()); // 5xx → retry with backoff

                return;
            }

            if ((int) filesize($sink) > $maxBytes) {
                $this->recordError($blocklist, $this->tooLarge($maxBytes));

                return;
            }

            $list = $normalizer->normalize($blocklist->format, $this->lines($sink));
        } finally {
            @unlink($sink);
        }

        $this->store($blocklist, $list, [
            'etag' => $response->header('ETag') ?: null,
            'last_modified' => $response->header('Last-Modified') ?: null,
            'last_fetched_at' => now(),
            'last_error' => null,
        ], $compile);
    }

    /**
     * RPZ zone read by AXFR from its primary (docs/16 C37), TSIG-signed when the list names a key. Private addresses
     * are allowed on purpose: RPZ primaries are usually internal. A refused or failed transfer is not retried.
     */
    private function fetchAxfr(Blocklist $blocklist, BlocklistNormalizer $normalizer, CompileFilterBundleAction $compile): void
    {
        try {
            $text = app(AxfrZoneSource::class)->fetch((string) $blocklist->axfr_server, (string) $blocklist->axfr_zone, $blocklist->axfr_tsig_key_id);
        } catch (ValidationException $e) {
            $this->recordError($blocklist, (string) collect($e->errors())->flatten()->first());

            return;
        }

        $this->store($blocklist, $normalizer->normalize(BlocklistFormat::Rpz, explode("\n", $text)), [
            'etag' => null, 'last_modified' => null, 'last_fetched_at' => now(), 'last_error' => null,
        ], $compile);
    }

    /**
     * Stores a changed list and recompiles in one transaction; an empty list never replaces a working one.
     *
     * @param  array{content: string, count: int}  $list
     * @param  array<string, mixed>  $meta
     */
    private function store(Blocklist $blocklist, array $list, array $meta, CompileFilterBundleAction $compile): void
    {
        if ($list['count'] === 0) {
            // An HTML error page served with 200 must not wipe a working list.
            $this->recordError($blocklist, __('No valid entries found in the downloaded list.'));

            return;
        }

        $sha256 = hash('sha256', $list['content']);

        if ($sha256 === $blocklist->checksum_sha256 && $blocklist->content()->exists()) {
            $blocklist->forceFill($meta)->save();

            return;
        }

        DB::transaction(function () use ($blocklist, $list, $sha256, $meta, $compile): void {
            BlocklistContent::query()->updateOrCreate(['blocklist_id' => $blocklist->id], ['sha256' => $sha256, 'content' => $list['content']]);
            $blocklist->forceFill([...$meta, 'checksum_sha256' => $sha256, 'rules_count' => $list['count']])->save();
            $compile->handle();
        });
    }

    /**
     * @return Generator<int, string>
     */
    private function lines(string $path): Generator
    {
        $handle = fopen($path, 'rb');
        if ($handle === false) {
            return;
        }

        try {
            while (($line = fgets($handle)) !== false) {
                yield $line;
            }
        } finally {
            fclose($handle);
        }
    }

    private function recordError(Blocklist $blocklist, string $error): void
    {
        $blocklist->forceFill(['last_error' => mb_substr($error, 0, 500), 'last_fetched_at' => now()])->save();
    }

    private function tooLarge(int $maxBytes): string
    {
        return __('The list exceeds the :size MB limit.', ['size' => (string) intdiv($maxBytes, 1024 * 1024)]);
    }
}
