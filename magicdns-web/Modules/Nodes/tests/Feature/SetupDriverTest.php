<?php

declare(strict_types=1);

use Illuminate\Support\Facades\File;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\Facades\Redis;
use Modules\Core\Settings\GeneralSettings;
use Modules\Nodes\Models\Node;

it('tests and adds an external driver from the setup wizard', function () {
    tap(app(GeneralSettings::class), fn (GeneralSettings $s) => $s->installed = false)->save();
    $envDir = sys_get_temp_dir().'/magicdns-setup-'.uniqid();
    File::ensureDirectoryExists($envDir);
    app()->useEnvironmentPath($envDir);
    Redis::shouldReceive('connection->ping')->andReturn(true);
    config(['services.magicdns_updates.url' => 'https://updates.example/latest.json']); // the wizard keeps check_updates only with a URL
    $pdns = 'http://pdns.setup:8081/api/v1/servers/localhost';
    Http::fake([
        $pdns => Http::response(['daemon_type' => 'authoritative', 'version' => '4.9.18']),
        $pdns.'/statistics' => Http::response([]),
        $pdns.'/zones' => Http::response([]),
    ]);
    $driver = ['name' => 'pdns1', 'driver_type' => 'powerdns-auth', 'sync_mode' => 'import_only', 'endpoint' => 'http://pdns.setup:8081', 'credentials' => ['api_key' => 'k']];

    $this->get('/setup')->assertOk()->assertInertia(fn ($page) => $page->where('dnsDrivers', fn ($d) => collect($d)->pluck('key')->contains('powerdns-auth')));
    $this->postJson('/setup/driver/test', [...$driver, 'credentials' => []])->assertUnprocessable()->assertJsonValidationErrors('credentials.api_key');
    $this->postJson('/setup/driver/test', $driver)->assertOk()->assertJson(['ok' => true, 'version' => '4.9.18', 'zones' => []]);
    expect(Node::query()->exists())->toBeFalse();

    $this->postJson('/setup', [
        'mode' => 'new',
        'instance' => ['organization_name' => 'Corp', 'public_url' => 'https://dns.corp.test', 'environment' => 'production',
            'timezone' => 'UTC', 'locale' => 'en', 'default_theme' => 'system', 'force_https' => true, 'telemetry_enabled' => false, 'check_updates' => true],
        'admin' => ['name' => 'Root', 'email' => 'root@corp.test', 'password' => 'Correct-Horse-Battery-9', 'password_confirmation' => 'Correct-Horse-Battery-9',
            'require_two_factor' => false, 'emergency_access' => false],
        'server' => ['kind' => 'driver', 'driver' => $driver, 'import' => true],
        'dns' => ['default_ttl' => 3600],
    ])->assertOk()->assertJsonFragment(['key' => 'driver', 'status' => 'done', 'imported' => 0, 'error' => null]);

    expect(Node::query()->sole()->only(['name', 'driver_type', 'sync_mode']))->toBe(['name' => 'pdns1', 'driver_type' => 'powerdns-auth', 'sync_mode' => 'import_only'])
        ->and(app(GeneralSettings::class)->check_updates)->toBeTrue();

    File::deleteDirectory($envDir);
});
