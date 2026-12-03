<?php

declare(strict_types=1);

namespace Modules\Core\Console;

use Illuminate\Console\Command;
use Modules\Core\Support\UpdateCheck;
use Throwable;

/**
 * Daily "check for updates": only when MAGICDNS_UPDATE_URL is set and general.check_updates is on.
 */
final class UpdateCheckCommand extends Command
{
    protected $signature = 'magicdns:updates:check';

    protected $description = 'Checks MAGICDNS_UPDATE_URL for a newer MagicDNS version (only when enabled)';

    public function handle(): int
    {
        if (! UpdateCheck::enabled()) {
            $this->line('Update check disabled: nothing sent.');

            return self::SUCCESS;
        }

        try {
            $latest = UpdateCheck::run();
        } catch (Throwable $e) {
            $this->warn('Update check failed: '.class_basename($e));

            return self::FAILURE;
        }
        $this->info("Latest version: {$latest['version']}.");

        return self::SUCCESS;
    }
}
