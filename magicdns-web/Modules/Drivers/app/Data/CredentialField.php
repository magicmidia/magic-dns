<?php

declare(strict_types=1);

namespace Modules\Drivers\Data;

use Closure;
use Modules\Drivers\Support\DriverHttp;
use Spatie\LaravelData\Data;

/**
 * One input of the driver's connection form (wizard step 2). `endpoint` is stored in nodes.endpoint; every other field
 * goes to nodes.credentials_encrypted, which never goes back to the browser.
 * Labels and help are translation keys (lang/*.json).
 */
class CredentialField extends Data
{
    public const array TYPES = ['text', 'password', 'url', 'textarea', 'select', 'number', 'checkbox'];

    /**
     * @param  'text'|'password'|'url'|'textarea'|'select'|'number'|'checkbox'  $type
     * @param  list<array{value: string, label: string}>  $options  select only
     */
    public function __construct(
        public string $name,
        public string $type,
        public string $label,
        public bool $required = false,
        public ?string $help = null,
        public array $options = [],
        public string|int|bool|null $default = null,
        public ?string $placeholder = null,
    ) {}

    /**
     * Laravel validation rules for this field, under `credentials.<name>` (or `endpoint`). URLs also go through the
     * SSRF guard (no userinfo, no link-local/metadata host).
     *
     * @return list<string|Closure>
     */
    public function rules(): array
    {
        $presence = $this->required && $this->type !== 'checkbox' ? 'required' : 'nullable';

        return match ($this->type) {
            'url' => [$presence, 'string', 'max:255', 'url:http,https', function (string $attribute, mixed $value, Closure $fail): void {
                if (is_string($value) && ($error = DriverHttp::endpointError($value)) !== null) {
                    $fail($error);
                }
            }],
            'number' => [$presence, 'integer', 'min:0', 'max:65535'],
            'checkbox' => ['nullable', 'boolean'],
            'select' => [$presence, 'string', 'in:'.implode(',', array_column($this->options, 'value'))],
            'textarea' => [$presence, 'string', 'max:16384'],
            default => [$presence, 'string', 'max:1024'],
        };
    }
}
