<?php

declare(strict_types=1);

namespace Modules\Zones\Support;

use Modules\Core\Support\Secrets;
use Modules\Zones\Actions\CreateTsigKeyAction;
use Modules\Zones\Contracts\TsigKeyring;
use Modules\Zones\Enums\TsigAlgorithm;
use Modules\Zones\Models\TsigKey;

final readonly class OwnedTsigKeys implements TsigKeyring
{
    public function __construct(private CreateTsigKeyAction $create) {}

    public function ensure(string $name): array
    {
        $fqdn = (string) DomainName::absolute($name);
        $key = TsigKey::query()->where('name', $fqdn)->first();
        if ($key === null) {
            ['key' => $key, 'secret' => $secret] = $this->create->handle($fqdn, TsigAlgorithm::HmacSha256);

            return ['name' => $key->name, 'algorithm' => $key->algorithm->value, 'secret' => $secret];
        }

        return ['name' => $key->name, 'algorithm' => $key->algorithm->value, 'secret' => base64_encode(Secrets::decrypt($key->secret, 'tsig:'.$key->id))];
    }
}
