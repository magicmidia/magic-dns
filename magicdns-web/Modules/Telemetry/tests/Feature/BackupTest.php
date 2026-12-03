<?php

declare(strict_types=1);

use Illuminate\Support\Facades\File;
use Illuminate\Support\Facades\Queue;
use Illuminate\Support\Str;
use Modules\Core\Enums\Role;
use Modules\Telemetry\Actions\RestoreBackupAction;
use Modules\Telemetry\Actions\RunBackupAction;
use Modules\Telemetry\Jobs\RestoreBackupJob;
use Modules\Telemetry\Jobs\RunBackupJob;
use Modules\Telemetry\Settings\BackupSettings;
use Modules\Zones\Actions\CreateZoneAction;
use Modules\Zones\Actions\UpsertRecordAction;
use Modules\Zones\Data\RecordData;
use Modules\Zones\Data\ZoneData;
use Modules\Zones\Models\Record;
use Modules\Zones\Models\Zone;

beforeEach(function () {
    // The assertions match the English messages; the app locale defaults to pt_BR.
    app()->setLocale('en');
    $settings = app(BackupSettings::class);
    $settings->path = 'pest-'.Str::lower(Str::random(8));
    $settings->password = 'correct horse battery';
    $settings->save();
    $this->folder = storage_path('app/backups/'.$settings->path);
});

afterEach(fn () => File::deleteDirectory($this->folder));

function backupZone(string $name): Zone
{
    $zone = app(CreateZoneAction::class)->handle(new ZoneData(name: $name, soa_primary_ns: 'ns1.'.$name, soa_admin_email: 'hostmaster@'.$name));
    app(UpsertRecordAction::class)->handle($zone, RecordData::from(['type' => 'A', 'name' => 'www', 'content' => '192.0.2.10', 'ttl' => 300]));

    return $zone;
}

it('backs up encrypted with BIND files and restores the zones over a changed database', function () {
    $zone = backupZone('bk.test');

    $run = app(RunBackupAction::class)->handle('manual');
    expect($run->status)->toBe('ok')->and($run->error)->toBeNull()->and($run->encrypted)->toBeTrue()
        ->and($run->contents['zones'])->toBeGreaterThanOrEqual(1)->and($run->contents['bind_files'])->toBeGreaterThanOrEqual(1);
    $file = storage_path('app/backups/'.$run->path);

    $zip = new ZipArchive;
    expect($zip->open($file))->toBeTrue()->and($zip->getFromName('manifest.json'))->toBeFalse();
    $zip->setPassword('correct horse battery');
    $manifest = json_decode((string) $zip->getFromName('manifest.json'), true);
    $bind = collect(range(0, $zip->numFiles - 1))->map(fn (int $i) => $zip->getNameIndex($i))->first(fn ($n) => str_ends_with((string) $n, 'bk.test.zone'));
    expect($manifest['tables']['zones'])->toBeGreaterThanOrEqual(1)->and((string) $zip->getFromName((string) $bind))->toContain('192.0.2.10');
    $zip->close();

    // Changes after the backup are undone by the restore.
    Record::query()->where('zone_id', $zone->id)->delete();
    $zone->delete();
    backupZone('later.test');

    expect(app(RestoreBackupAction::class)->handle($file, 'wrong', false, 'cli'))
        ->status->toBe('failed')->error->toContain('wrong password');

    $restore = app(RestoreBackupAction::class)->handle($file, 'correct horse battery', false, 'cli');
    expect($restore->status)->toBe('ok')
        ->and(Zone::query()->where('name', 'bk.test.')->exists())->toBeTrue()
        ->and(Record::query()->where('zone_id', $zone->id)->where('content', '192.0.2.10')->exists())->toBeTrue()
        ->and(Zone::query()->where('name', 'later.test.')->exists())->toBeFalse();
});

it('runs, downloads and restores from the Web, the restore behind the user password', function () {
    Queue::fake([RunBackupJob::class, RestoreBackupJob::class]);
    $admin = userWithRole(Role::Admin);

    $this->actingAs($admin)->get('/settings/backup')->assertInertia(fn ($page) => $page
        ->component('Telemetry::Backup', false)->where('settings.has_password', true)->missing('settings.password'));
    $this->put('/settings/backup', [
        'enabled' => true, 'frequency' => 'weekly', 'retention_days' => 7, 'destination' => 'local', 'path' => app(BackupSettings::class)->path,
        'encrypt' => true, 'include_keys' => false, 'export_bind' => true,
    ])->assertSessionHasNoErrors();
    expect(app(BackupSettings::class)->refresh())->frequency->toBe('weekly')->password->toBe('correct horse battery');

    $this->post('/settings/backup/run')->assertRedirect();
    Queue::assertPushed(RunBackupJob::class, fn (RunBackupJob $job) => $job->trigger === 'manual' && $job->userId === $admin->id);

    $run = app(RunBackupAction::class)->handle('manual');
    $this->get("/settings/backup/runs/{$run->id}/download")->assertOk()->assertDownload(basename((string) $run->path));

    $this->post("/settings/backup/runs/{$run->id}/restore", ['password' => 'nope'])->assertSessionHasErrors('password');
    Queue::assertNotPushed(RestoreBackupJob::class);
    $this->post("/settings/backup/runs/{$run->id}/restore", ['password' => 'password'])->assertSessionHasNoErrors();
    Queue::assertPushed(RestoreBackupJob::class, fn (RestoreBackupJob $job) => $job->backupRunId === $run->id);

    $this->actingAs(userWithRole(Role::Auditor))->get('/settings/backup')->assertForbidden();
});
