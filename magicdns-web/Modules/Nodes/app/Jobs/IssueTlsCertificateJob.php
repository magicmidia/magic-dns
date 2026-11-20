<?php

declare(strict_types=1);

namespace Modules\Nodes\Jobs;

use Illuminate\Contracts\Queue\ShouldBeUnique;
use Illuminate\Contracts\Queue\ShouldQueue;
use Illuminate\Foundation\Queue\Queueable;
use Modules\Nodes\Actions\IssueAcmeCertificateAction;
use Modules\Nodes\Enums\TlsCertificateStatus;
use Modules\Nodes\Models\TlsCertificate;
use Throwable;

/**
 * Issues or renews one ACME certificate; every failure is kept in `last_error`, the last one marks it `failed`.
 */
final class IssueTlsCertificateJob implements ShouldBeUnique, ShouldQueue
{
    use Queueable;

    public int $tries = 3;

    /** DNS propagation + order polling can take minutes. */
    public int $timeout = 900;

    public function __construct(public string $certificateId) {}

    /**
     * @return list<int>
     */
    public function backoff(): array
    {
        return [60, 300, 900];
    }

    public function uniqueId(): string
    {
        return $this->certificateId;
    }

    public function handle(IssueAcmeCertificateAction $issue): void
    {
        $certificate = TlsCertificate::query()->find($this->certificateId);
        if ($certificate === null) {
            return;
        }

        $certificate->fill(['status' => TlsCertificateStatus::Issuing])->save();
        try {
            $issue->handle($certificate);
        } catch (Throwable $e) {
            $certificate->fill(['last_error' => mb_substr($e->getMessage(), 0, 2000)])->save();

            throw $e;
        }
    }

    public function failed(?Throwable $e): void
    {
        TlsCertificate::query()->whereKey($this->certificateId)->update([
            'status' => TlsCertificateStatus::Failed,
            'last_error' => mb_substr((string) $e?->getMessage(), 0, 2000),
        ]);
    }
}
