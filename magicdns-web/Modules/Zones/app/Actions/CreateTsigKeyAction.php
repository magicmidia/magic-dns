<?php

declare(strict_types=1);

namespace Modules\Zones\Actions;

use Illuminate\Database\UniqueConstraintViolationException;
use Illuminate\Support\Str;
use Illuminate\Validation\ValidationException;
use Modules\Core\Support\Secrets;
use Modules\Zones\Enums\TsigAlgorithm;
use Modules\Zones\Models\TsigKey;
use Modules\Zones\Support\DomainName;

/**
 * New TSIG key (docs/12 §4): secret generated (32 random bytes) or given in base64. The caller shows the returned
 * base64 secret once; afterwards it only exists in the KEK envelope (AAD `tsig:<id>`).
 */
final class CreateTsigKeyAction
{
    private const MIN_SECRET_BYTES = 16;

    /**
     * @return array{key: TsigKey, secret: string}
     */
    public function handle(string $name, TsigAlgorithm $algorithm, ?string $secret = null): array
    {
        $fqdn = DomainName::absolute($name);
        $raw = $secret === null || trim($secret) === '' ? random_bytes(32) : base64_decode(trim($secret), true);

        $errors = array_filter([
            'name' => $fqdn === null ? __('Invalid key name (use a domain name, e.g. transfer.example.com).') : null,
            'secret' => $raw === false || strlen($raw) < self::MIN_SECRET_BYTES ? __('The secret must be base64 of at least :n bytes.', ['n' => self::MIN_SECRET_BYTES]) : null,
        ]);
        if ($errors === [] && TsigKey::query()->where('name', $fqdn)->exists()) {
            $errors['name'] = __('A TSIG key with this name already exists.');
        }
        if ($errors !== []) {
            throw ValidationException::withMessages($errors);
        }

        $id = strtolower((string) Str::ulid());
        try {
            $key = TsigKey::query()->create([
                'id' => $id,
                'name' => $fqdn,
                'algorithm' => $algorithm,
                'secret' => Secrets::encrypt((string) $raw, 'tsig:'.$id),
            ]);
        } catch (UniqueConstraintViolationException) {
            throw ValidationException::withMessages(['name' => __('A TSIG key with this name already exists.')]);
        }

        return ['key' => $key, 'secret' => base64_encode((string) $raw)];
    }
}
