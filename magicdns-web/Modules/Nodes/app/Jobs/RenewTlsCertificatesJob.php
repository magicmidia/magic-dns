<?php

declare(strict_types=1);

namespace Modules\Nodes\Jobs;

use Illuminate\Contracts\Queue\ShouldQueue;
use Illuminate\Foundation\Queue\Queueable;
use Modules\Nodes\Enums\TlsCertificateSource;
use Modules\Nodes\Enums\TlsCertificateStatus;
use Modules\Nodes\Models\TlsCertificate;

/**
 * Daily: ACME certificates within `renew_days` of expiry, and failed ones (one retry per day), are (re)issued.
 */
final class RenewTlsCertificatesJob implements ShouldQueue
{
    use Queueable;

    public function handle(): void
    {
        TlsCertificate::query()
            ->where('source', TlsCertificateSource::Acme)
            ->where(fn ($q) => $q
                ->where('status', TlsCertificateStatus::Failed)
                ->orWhere(fn ($q) => $q->where('status', TlsCertificateStatus::Valid)
                    ->where('not_after', '<=', now()->addDays((int) config('nodes.acme.renew_days', 30)))))
            ->pluck('id')
            ->each(fn (string $id) => IssueTlsCertificateJob::dispatch($id));
    }
}
