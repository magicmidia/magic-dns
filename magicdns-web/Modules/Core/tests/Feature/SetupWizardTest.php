<?php

declare(strict_types=1);

use App\Models\User;
use Illuminate\Support\Facades\File;
use Illuminate\Support\Facades\Redis;
use Modules\Core\Settings\GeneralSettings;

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
        'dns' => ['default_ttl' => 3600],
    ];
}

it('runs the wizard once: creates the admin, writes .env and closes /setup', function () {
    Redis::shouldReceive('connection->ping')->andReturn(true);

    $this->get('/login')->assertRedirect('/setup');
    $this->get('/setup')->assertOk();
    $this->postJson('/setup', setupPayload())->assertOk()->assertJsonPath('next', url('/nodes'));

    $admin = User::query()->where('email', 'root@corp.test')->sole();
    expect($admin->hasRole('admin'))->toBeTrue()->and($admin->require_two_factor)->toBeTrue()
        ->and(app(GeneralSettings::class)->installed)->toBeTrue()
        ->and(File::get($this->envDir.'/.env'))->toContain('APP_URL=https://dns.corp.test');
    $this->assertAuthenticatedAs($admin);

    $this->get('/setup')->assertNotFound();
});

it('blocks the installation while a requirement fails', function () {
    Redis::shouldReceive('connection->ping')->andThrow(new RuntimeException('down'));

    $this->postJson('/setup', setupPayload())->assertUnprocessable()->assertJsonValidationErrors('requirements');
    expect(User::query()->exists())->toBeFalse();
});
