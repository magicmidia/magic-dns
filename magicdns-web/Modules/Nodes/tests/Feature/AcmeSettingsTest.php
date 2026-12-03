<?php

declare(strict_types=1);

use Illuminate\Support\Facades\Http;
use Illuminate\Support\Facades\Queue;
use Modules\Core\Enums\Role;
use Modules\Nodes\Jobs\IssueTlsCertificateJob;
use Modules\Nodes\Jobs\RenewTlsCertificatesJob;
use Modules\Nodes\Models\TlsCertificate;
use Modules\Nodes\Settings\AcmeSettings;

/**
 * docs/16 C36: ACME settings on the generic settings screen, renewal window, "Testar" and certificate usage.
 */
it('saves the ACME settings, renews within renew_days, tests the directory and records the certificate usage', function () {
    Queue::fake();
    $this->actingAs(userWithRole(Role::Admin));
    $this->put('/settings/acme', ['directory_url' => 'https://ca.corp.test/directory', 'contact_email' => '', 'renew_days' => 10])->assertSessionHasNoErrors();
    expect(app(AcmeSettings::class)->renew_days)->toBe(10);

    $cert = fn (int $days) => TlsCertificate::query()->create(['name' => "c{$days}", 'domains' => ['dot.corp.test'], 'source' => 'acme', 'status' => 'valid', 'not_after' => now()->addDays($days)]);
    $soon = $cert(9);
    $cert(20);
    (new RenewTlsCertificatesJob)->handle();
    Queue::assertPushed(IssueTlsCertificateJob::class, 1);
    Queue::assertPushed(IssueTlsCertificateJob::class, fn ($job) => $job->certificateId === $soon->id);

    Http::fake(['https://ca.corp.test/directory' => Http::response(['newOrder' => 'https://ca.corp.test/new-order'])]);
    $this->post('/security/certificates/acme-test')->assertSessionHasNoErrors();

    $this->put("/security/certificates/{$soon->id}/usage", ['usage' => ['dot', 'xot']])->assertSessionHasNoErrors();
    $this->put("/security/certificates/{$soon->id}/usage", ['usage' => ['ftp']])->assertSessionHasErrors('usage.0');
    expect($soon->fresh()->usage)->toBe(['dot', 'xot']);
});
