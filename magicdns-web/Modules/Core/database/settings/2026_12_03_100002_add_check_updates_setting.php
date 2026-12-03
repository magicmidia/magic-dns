<?php

declare(strict_types=1);

use Spatie\LaravelSettings\Migrations\SettingsMigration;

/**
 * "Verificar atualizações" of the setup wizard (docs/16 M-SETUP): stored preference only, nothing is fetched.
 */
return new class extends SettingsMigration
{
    public function up(): void
    {
        $this->migrator->add('general.check_updates', false);
    }
};
