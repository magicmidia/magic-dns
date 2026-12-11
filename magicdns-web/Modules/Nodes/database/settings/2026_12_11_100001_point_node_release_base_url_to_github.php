<?php

declare(strict_types=1);

use Spatie\LaravelSettings\Migrations\SettingsMigration;

/**
 * The node installer downloads binaries from the project's real repository; a URL the admin changed is kept.
 */
return new class extends SettingsMigration
{
    private const OLD = 'https://github.com/magicdns/magicdns/releases/download';

    private const NEW = 'https://github.com/magicmidia/magic-dns/releases/download';

    public function up(): void
    {
        $this->migrator->update('nodes.release_base_url', fn (string $url): string => $url === self::OLD ? self::NEW : $url);
    }
};
