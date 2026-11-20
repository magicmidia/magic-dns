<?php

declare(strict_types=1);

namespace Modules\Filtering\Jobs;

use Illuminate\Contracts\Queue\ShouldQueue;
use Illuminate\Foundation\Queue\Queueable;
use Modules\Filtering\Models\Blocklist;

/**
 * Every 5 minutes (FilteringServiceProvider): queues a download for each enabled list whose interval elapsed.
 */
final class RefreshDueBlocklistsJob implements ShouldQueue
{
    use Queueable;

    public function handle(): void
    {
        Blocklist::query()->due()->pluck('id')->each(fn (string $id) => FetchBlocklistJob::dispatch($id));
    }
}
