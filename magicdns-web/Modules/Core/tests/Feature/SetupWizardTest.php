<?php

declare(strict_types=1);

use App\Models\User;
use Illuminate\Http\UploadedFile;
use Illuminate\Support\Facades\File;
use Illuminate\Support\Facades\Redis;
use Modules\Core\Contracts\BackupRestore;
use Modules\Core\Settings\GeneralSettings;
use Modules\Zones\Settings\ZoneDefaultsSettings;
use PragmaRX\Google2FA\Google2FA;

beforeEach(function () {
    tap(app(GeneralSettings::class), fn (GeneralSettings $s) => $s->installed = false)->save();
    // Never touch the real .env: the wizard writes into a temporary one.
    $this->envDir = sys_get_temp_dir().'/magicdns-setup-'.uniqid();
    File::ensureDirectoryExists($this->envDir);
    app()->useEnvironmentPath($this->envDir);
});

afterEach(fn () => File::deleteDirectory($this->envDir));

/**
 * @return array<string, mixed>
 */
function setupPayload(): array
{
    return [
        'mode' => 'new',
        'instance' => ['organization_name' => 'Corp', 'public_url' => 'https://dns.corp.test', 'environment' => 'production',
            'timezone' => 'America/Sao_Paulo', 'locale' => 'pt_BR', 'default_theme' => 'system', 'force_https' => true, 'telemetry_enabled' => false],
        'admin' => ['name' => 'Root', 'email' => 'root@corp.test', 'password' => 'Correct-Horse-Battery-9', 'password_confirmation' => 'Correct-Horse-Battery-9',
            'require_two_factor' => true, 'emergency_access' => false],
        'server' => ['kind' => 'node'],
        'dns' => ['default_ttl' => 3600, 'ns' => ['NS1.corp.test', 'ns2.corp.test.'], 'soa_contact' => 'hostmaster@corp.test'],
    ];
}

it('runs the wizard once: creates the admin, writes .env and closes /setup', function () {
    Redis::shouldReceive('connection->ping')->andReturn(true);

    $this->get('/login')->assertRedirect('/setup');
    $this->get('/setup')->assertOk();
    // Required 2FA: enrolled and confirmed inside the wizard before the installation.
    $this->postJson('/setup', setupPayload())->assertUnprocessable()->assertJsonValidationErrors('admin.two_factor');
    $enrollment = $this->postJson('/setup/two-factor', ['email' => 'root@corp.test'])->assertOk()->json();
    expect($enrollment['recovery_codes'])->toHaveCount(8)->and($enrollment['svg'])->toContain('<svg');
    $this->postJson('/setup/two-factor/confirm', ['code' => '000000'])->assertUnprocessable();
    $this->postJson('/setup/two-factor/confirm', ['code' => app(Google2FA::class)->getCurrentOtp($enrollment['secret'])])->assertOk();
    $result = $this->postJson('/setup', setupPayload())->assertOk()->assertJsonPath('next', url('/topology'))->json();
    // "Nó magic-dnsd": a registration token and its install command, on the address the wizard just saved.
    expect(collect($result['tasks'])->firstWhere('key', 'node')['install_command'])->toStartWith('curl -fsSL https://dns.corp.test/install/node.sh')->toContain('--token ');

    $admin = User::query()->where('email', 'root@corp.test')->sole();
    $zoneDefaults = app(ZoneDefaultsSettings::class);
    expect($admin->hasRole('admin'))->toBeTrue()->and($admin->require_two_factor)->toBeTrue()
        ->and($admin->hasEnabledTwoFactorAuthentication())->toBeTrue()
        ->and($admin->recoveryCodes())->toBe($enrollment['recovery_codes'])
        ->and($zoneDefaults->soa_admin_email)->toBe('hostmaster@corp.test')
        ->and($zoneDefaults->default_ns['external'])->toBe(['ns1.corp.test.', 'ns2.corp.test.'])
        ->and(app(GeneralSettings::class)->installed)->toBeTrue()
        ->and(File::get($this->envDir.'/.env'))->toContain('APP_URL=https://dns.corp.test');
    $this->assertAuthenticatedAs($admin);

    $this->get('/setup')->assertNotFound();
});

it('restores an uploaded backup after confirmation and ends at the login', function () {
    Redis::shouldReceive('connection->ping')->andReturn(true);
    $restored = [];
    app()->instance(BackupRestore::class, new class($restored) implements BackupRestore
    {
        /** @param list<array{string, string|null}> $calls */
        public function __construct(private array &$calls) {}

        public function restore(string $zipPath, ?string $password): array
        {
            $this->calls[] = [basename($zipPath), $password];

            return $password === 'secret' ? ['ok' => true, 'error' => null, 'zones' => 2, 'records' => 9] : ['ok' => false, 'error' => 'Wrong password.', 'zones' => 0, 'records' => 0];
        }
    });
    // A new upload per request: the endpoint moves the file away.
    $zip = fn () => UploadedFile::fake()->create('magicdns-2026-12-01.zip', 4, 'application/zip');

    $this->postJson('/setup/restore', ['file' => $zip(), 'password' => 'secret'])->assertUnprocessable()->assertJsonValidationErrors('confirm');
    $this->postJson('/setup/restore', ['file' => $zip(), 'password' => 'nope', 'confirm' => true])->assertUnprocessable()->assertJsonValidationErrors(['file' => 'Wrong password.']);
    expect(app(GeneralSettings::class)->installed)->toBeFalse();

    $this->postJson('/setup/restore', ['file' => $zip(), 'password' => 'secret', 'confirm' => true])->assertOk()
        ->assertJsonPath('next', url('/login'))->assertJsonPath('tasks.0.zones', 2);
    expect($restored)->toHaveCount(2)->and(app(GeneralSettings::class)->refresh()->installed)->toBeTrue();
    $this->get('/setup')->assertNotFound();
});

it('blocks the installation while a requirement fails', function () {
    Redis::shouldReceive('connection->ping')->andThrow(new RuntimeException('down'));

    $this->postJson('/setup', setupPayload())->assertUnprocessable()->assertJsonValidationErrors('requirements');
    expect(User::query()->exists())->toBeFalse();
});
