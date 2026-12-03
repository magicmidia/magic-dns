<?php

declare(strict_types=1);

namespace Modules\Nodes\Settings;

use Spatie\LaravelSettings\Settings;

/**
 * ACME issuance (docs/16 C36), edited on Core's generic `settings/acme` screen. Seeded from config/env (nodes.acme).
 */
class AcmeSettings extends Settings
{
    /** RFC 8555 directory (Let's Encrypt production/staging or an internal CA). */
    public string $directory_url;

    /** Account contact; null = none. */
    public ?string $contact_email;

    /** Renew ACME certificates this many days before expiry. */
    public int $renew_days;

    public static function group(): string
    {
        return 'acme';
    }

    /**
     * @return array<string, list<mixed>>
     */
    public static function rules(): array
    {
        return [
            'directory_url' => ['required', 'url:https,http', 'max:255'],
            'contact_email' => ['present', 'nullable', 'email', 'max:255'],
            'renew_days' => ['required', 'integer', 'between:1,60'],
        ];
    }
}
