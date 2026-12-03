<?php

declare(strict_types=1);

namespace Modules\Core\Console;

use Illuminate\Console\Command;
use Modules\Core\Settings\GeneralSettings;

/**
 * Reopens the setup wizard (docs/16 C20).
 */
final class SetupCommand extends Command
{
    protected $signature = 'magicdns:setup {--force : Reopen /setup on an installed instance}';

    protected $description = 'Shows the setup state or reopens the setup wizard (/setup)';

    public function handle(GeneralSettings $settings): int
    {
        if (! $this->option('force')) {
            $this->line($settings->installed ? 'Installed: /setup is closed (use --force to reopen it).' : 'Not installed: open /setup in the browser.');

            return self::SUCCESS;
        }

        $settings->installed = false;
        $settings->save();
        $this->warn('The setup wizard is open at /setup until it is completed again.');

        return self::SUCCESS;
    }
}
