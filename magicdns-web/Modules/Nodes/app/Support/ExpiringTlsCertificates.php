<?php

declare(strict_types=1);

namespace Modules\Nodes\Support;

use Carbon\CarbonInterface;
use Modules\Core\Contracts\ExpiringItems;
use Modules\Nodes\Models\TlsCertificate;

/**
 * `expiring` notification items of Nodes (docs/16 C39): TLS certificates (DoT/DoH/DoQ/XoT) by `not_after`.
 */
final class ExpiringTlsCertificates implements ExpiringItems
{
    public function between(CarbonInterface $from, CarbonInterface $to): array
    {
        return TlsCertificate::query()->whereBetween('not_after', [$from, $to])->orderBy('not_after')->get(['id', 'name', 'not_after'])
            ->map(fn (TlsCertificate $certificate): array => [
                'key' => 'tls:'.$certificate->id,
                'title' => __('TLS certificate :name', ['name' => $certificate->name]),
                'expires_at' => $certificate->not_after ?? $to,
                'url' => url('/security/certificates'),
            ])->values()->all();
    }
}
