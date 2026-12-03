<?php

declare(strict_types=1);

use Spatie\LaravelSettings\Migrations\SettingsMigration;

/**
 * docs/16 C36: ACME settings editable in the panel; first values from config/env (ACME_DIRECTORY_URL, ACME_CONTACT_EMAIL).
 */
return new class extends SettingsMigration
{
    public function up(): void
    {
        $this->migrator->add('acme.directory_url', (string) config('nodes.acme.directory_url'));
        $this->migrator->add('acme.contact_email', config('nodes.acme.contact_email') ?: null);
        $this->migrator->add('acme.renew_days', (int) config('nodes.acme.renew_days', 30));
    }
};
