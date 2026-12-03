<?php

declare(strict_types=1);

namespace Modules\Nodes\Http\Controllers;

use Illuminate\Http\RedirectResponse;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\Str;
use Illuminate\Validation\Rule;
use Illuminate\Validation\ValidationException;
use Inertia\Inertia;
use Inertia\Response;
use Modules\Nodes\Actions\UploadTlsCertificateAction;
use Modules\Nodes\Enums\TlsCertificateSource;
use Modules\Nodes\Enums\TlsCertificateStatus;
use Modules\Nodes\Jobs\IssueTlsCertificateJob;
use Modules\Nodes\Models\Cluster;
use Modules\Nodes\Models\TlsCertificate;
use Modules\Nodes\Settings\AcmeSettings;
use Throwable;

/**
 * Security → TLS certificates for DoT/DoH/DoQ (docs/12 §5); `security.manage`.
 */
final class TlsCertificateController
{
    private const MAX_DOMAINS = 100;

    public const array USAGES = ['dot', 'doh', 'doq', 'xot'];

    public function index(): Response
    {
        return Inertia::render('Nodes::TlsCertificates', [
            'certificates' => TlsCertificate::query()->with('cluster:id,name')->orderBy('name')->get()->map(fn (TlsCertificate $c): array => [
                'id' => $c->id,
                'name' => $c->name,
                'domains' => $c->domains,
                'source' => $c->source->value,
                'cluster' => $c->cluster?->name,
                'not_after' => $c->not_after?->toIso8601String(),
                'status' => $c->status->value,
                'last_error' => $c->last_error,
                'usage' => $c->usage ?? [],
            ]),
            'clusters' => Cluster::query()->orderBy('name')->get(['id', 'name']),
            'acmeDirectory' => app(AcmeSettings::class)->directory_url,
            // docs/16 C36
            'acme' => app(AcmeSettings::class)->toArray(),
            'usages' => self::USAGES,
        ]);
    }

    public function storeAcme(Request $request): RedirectResponse
    {
        $data = $request->validate([
            'name' => ['required', 'string', 'max:120'],
            'domains' => ['required', 'array', 'min:1', 'max:'.self::MAX_DOMAINS],
            'domains.*' => ['required', 'string', 'max:253'],
            'cluster_id' => ['nullable', 'string', 'exists:clusters,id'],
            ...self::usageRules(),
        ]);

        $domains = [];
        foreach ($data['domains'] as $i => $domain) {
            $domain = rtrim(strtolower(trim((string) $domain)), '.');
            if (preg_match('/^(\*\.)?([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,61}[a-z0-9]$/', $domain) !== 1 || strlen($domain) > 253) {
                throw ValidationException::withMessages(["domains.{$i}" => __('Invalid domain name: :value', ['value' => $domain])]);
            }
            $domains[$domain] = true;
        }

        $certificate = TlsCertificate::query()->create([
            'id' => strtolower((string) Str::ulid()),
            'name' => trim($data['name']),
            'domains' => array_keys($domains),
            'source' => TlsCertificateSource::Acme,
            'cluster_id' => $data['cluster_id'] ?? null,
            'status' => TlsCertificateStatus::Pending,
            'usage' => array_values(array_unique($data['usage'] ?? [])),
        ]);
        IssueTlsCertificateJob::dispatch($certificate->id);

        return back()->with('success', __('Certificate requested; issuance runs in the background.'));
    }

    public function storeCustom(Request $request, UploadTlsCertificateAction $upload): RedirectResponse
    {
        $data = $request->validate([
            'name' => ['required', 'string', 'max:120'],
            'cluster_id' => ['nullable', 'string', 'exists:clusters,id'],
            'cert_pem' => ['required', 'string', 'max:65536'],
            'key_pem' => ['required', 'string', 'max:16384'],
            ...self::usageRules(),
        ]);
        $upload->handle(trim($data['name']), $data['cluster_id'] ?? null, $data['cert_pem'], $data['key_pem'])
            ->update(['usage' => array_values(array_unique($data['usage'] ?? []))]);

        return back()->with('success', __('Certificate uploaded.'));
    }

    public function renew(TlsCertificate $certificate): RedirectResponse
    {
        if ($certificate->source !== TlsCertificateSource::Acme) {
            throw ValidationException::withMessages(['certificate' => __('Only ACME certificates can be renewed here; upload a new custom certificate instead.')]);
        }
        IssueTlsCertificateJob::dispatch($certificate->id);
        activity()->performedOn($certificate)->log('certificate renewal requested');

        return back()->with('success', __('Renewal queued.'));
    }

    /**
     * What the certificate serves (docs/16 C36).
     */
    public function usage(TlsCertificate $certificate, Request $request): RedirectResponse
    {
        $data = $request->validate(['usage' => ['present', ...self::usageRules()['usage']], 'usage.*' => self::usageRules()['usage.*']]);
        $certificate->update(['usage' => array_values(array_unique($data['usage']))]);

        return back()->with('success', __('Certificate saved.'));
    }

    /**
     * "Testar" of the ACME settings: the directory answers with the RFC 8555 resources.
     */
    public function testAcme(): RedirectResponse
    {
        $url = app(AcmeSettings::class)->directory_url;
        try {
            $ok = is_string(Http::timeout(10)->get($url)->json('newOrder'));
        } catch (Throwable) {
            $ok = false;
        }

        return $ok
            ? back()->with('success', __('ACME directory reachable.'))
            : back()->withErrors(['directory_url' => __('The ACME directory :url did not answer.', ['url' => $url])]);
    }

    /**
     * @return array<string, list<mixed>>
     */
    private static function usageRules(): array
    {
        return ['usage' => ['sometimes', 'array', 'max:4'], 'usage.*' => ['string', Rule::in(self::USAGES)]];
    }

    public function destroy(TlsCertificate $certificate): RedirectResponse
    {
        $certificate->delete();

        return back()->with('success', __('Certificate deleted.'));
    }
}
