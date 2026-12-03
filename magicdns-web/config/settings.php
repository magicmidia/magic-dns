<?php

use Modules\Core\Models\SettingsProperty;
use Modules\Core\Settings\GeneralSettings;
use Modules\Core\Settings\LogSettings;
use Modules\Core\Settings\NotificationSettings;
use Modules\Core\Settings\SecuritySettings;
use Modules\Core\Settings\SsoSettings;
use Modules\Filtering\Settings\FilteringSettings;
use Modules\Nodes\Settings\AcmeSettings;
use Modules\Nodes\Settings\NodeSettings;
use Modules\Telemetry\Settings\BackupSettings;
use Modules\Telemetry\Settings\TelemetrySettings;
use Modules\Zones\Settings\DnssecSettings;
use Modules\Zones\Settings\TransferSettings;
use Modules\Zones\Settings\ZoneDefaultsSettings;
use Spatie\LaravelData\Data;
use Spatie\LaravelSettings\SettingsCasts\DataCast;
use Spatie\LaravelSettings\SettingsCasts\DateTimeInterfaceCast;
use Spatie\LaravelSettings\SettingsCasts\DateTimeZoneCast;
use Spatie\LaravelSettings\SettingsRepositories\DatabaseSettingsRepository;
use Spatie\LaravelSettings\SettingsRepositories\RedisSettingsRepository;

return [

    /*
     * Each settings class used in your application must be registered, you can
     * put them (manually) here.
     */
    'settings' => [
        GeneralSettings::class,
        TelemetrySettings::class,
        SecuritySettings::class,
        LogSettings::class,
        SsoSettings::class,
        NotificationSettings::class,
        TransferSettings::class,
        ZoneDefaultsSettings::class,
        DnssecSettings::class,
        FilteringSettings::class,
        NodeSettings::class,
        AcmeSettings::class,
        BackupSettings::class,
    ],

    /*
     * The path where the settings classes will be created.
     */
    'setting_class_path' => app_path('Settings'),

    /*
     * In these directories settings migrations will be stored and ran when migrating. A settings
     * migration created via the make:settings-migration command will be stored in the first path or
     * a custom defined path when running the command.
     */
    'migrations_paths' => [
        database_path('settings'),
        base_path('Modules/Core/database/settings'),
        base_path('Modules/Telemetry/database/settings'),
        base_path('Modules/Zones/database/settings'),
        base_path('Modules/Filtering/database/settings'),
        base_path('Modules/Nodes/database/settings'),
    ],

    /*
     * When no repository was set for a settings class the following repository
     * will be used for loading and saving settings.
     */
    'default_repository' => 'database',

    /*
     * Settings will be stored and loaded from these repositories.
     */
    'repositories' => [
        'database' => [
            'type' => DatabaseSettingsRepository::class,
            'model' => SettingsProperty::class,
            'table' => null,
            'connection' => null,
        ],
        'redis' => [
            'type' => RedisSettingsRepository::class,
            'connection' => null,
            'prefix' => null,
        ],
    ],

    /*
     * The encoder and decoder will determine how settings are stored and
     * retrieved in the database. By default, `json_encode` and `json_decode`
     * are used.
     */
    'encoder' => null,
    'decoder' => null,

    /*
     * The contents of settings classes can be cached through your application,
     * settings will be stored within a provided Laravel store and can have an
     * additional prefix.
     */
    'cache' => [
        'enabled' => (bool) env('SETTINGS_CACHE_ENABLED', false),
        'store' => null,
        'prefix' => null,
        'ttl' => null,

        /*
         * When enabled, uses Laravel's memoized cache driver (requires Laravel 12.9+)
         * to keep resolved values in memory during a single request.
         */
        'memo' => env('SETTINGS_CACHE_MEMO', false),
    ],

    /*
     * These global casts will be automatically used whenever a property within
     * your settings class isn't a default PHP type.
     */
    'global_casts' => [
        DateTimeInterface::class => DateTimeInterfaceCast::class,
        DateTimeZone::class => DateTimeZoneCast::class,
        //        Spatie\DataTransferObject\DataTransferObject::class => Spatie\LaravelSettings\SettingsCasts\DtoCast::class,
        Data::class => DataCast::class,
    ],

    /*
     * The package will look for settings in these paths and automatically
     * register them.
     */
    'auto_discover_settings' => [
        app_path('Settings'),
    ],

    /*
     * Automatically discovered settings classes can be cached, so they don't
     * need to be searched each time the application boots up.
     */
    'discovered_settings_cache_path' => base_path('bootstrap/cache'),
];
