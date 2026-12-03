<?php

declare(strict_types=1);

namespace Modules\Core\Settings;

use Illuminate\Validation\Rule;
use Spatie\LaravelSettings\Settings;

class GeneralSettings extends Settings
{
    public string $organization_name;

    /** Default TTL (seconds) offered for new records. */
    public int $default_ttl;

    /** false = the setup wizard (/setup) is open (docs/16 C20); `magicdns:setup --force` reopens it. */
    public bool $installed;

    public ?string $public_url;

    /** production | staging | development */
    public string $environment;

    public string $timezone;

    /** pt_BR | en */
    public string $locale;

    /** light | dark | system */
    public string $default_theme;

    public bool $force_https;

    /** Daily check of MAGICDNS_UPDATE_URL (UpdateCheck); editable only while that URL is set. */
    public bool $check_updates;

    /** Opt-in anonymous telemetry (docs/16 §8.1, 8-13); sent only when MAGICDNS_TELEMETRY_URL is set. */
    public bool $telemetry_enabled;

    /** Random id of this installation in the telemetry payload (no hostname, no IP). */
    public string $instance_id;

    public static function group(): string
    {
        return 'general';
    }

    /**
     * Validation of `PUT /settings/general` (fields the panel edits; `installed`/`instance_id` are internal).
     *
     * @return array<string, list<mixed>>
     */
    public static function rules(): array
    {
        return [
            'organization_name' => ['required', 'string', 'max:120'],
            'default_ttl' => ['required', 'integer', 'between:0,2147483647'],
            'public_url' => ['nullable', 'url:http,https', 'max:255'],
            'environment' => ['required', Rule::in(['production', 'staging', 'development'])],
            'timezone' => ['required', 'timezone:all'],
            'locale' => ['required', Rule::in(['pt_BR', 'en'])],
            'default_theme' => ['required', Rule::in(['light', 'dark', 'system'])],
            'force_https' => ['required', 'boolean'],
            'telemetry_enabled' => ['required', 'boolean'],
            ...((string) config('services.magicdns_updates.url') !== '' ? ['check_updates' => ['required', 'boolean']] : []),
        ];
    }
}
