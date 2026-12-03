<?php

declare(strict_types=1);

use Illuminate\Http\Client\Request;
use Illuminate\Support\Facades\Http;
use Modules\Core\Enums\Role;
use Modules\Core\Settings\LogSettings;
use Modules\Telemetry\Jobs\ExportLogsJob;

beforeEach(fn () => $this->actingAs(userWithRole(Role::Admin)));

it('delivers the test event to a fake HTTP collector in the three formats', function (string $format, string $expected) {
    Http::fake(['collector.test/*' => Http::response(['ok' => true])]);

    $this->post('/settings/log-retention/export/test', ['export_destination' => 'http_json', 'export_address' => 'https://collector.test/in', 'export_format' => $format])
        ->assertSessionHasNoErrors();

    Http::assertSent(fn (Request $r): bool => $r->url() === 'https://collector.test/in' && str_contains($r->body(), $expected));
})->with([
    ['json', '"action":"magicdns.test"'],
    ['cef', 'CEF:0|MagicDNS|Control Plane|'],
    ['rfc5424', '<109>1 '],
]);

it('delivers the test event to a fake syslog server with octet counting and to a file', function () {
    $server = stream_socket_server('tcp://127.0.0.1:0', $errno, $error);
    $port = (int) substr((string) strrchr((string) stream_socket_get_name($server, false), ':'), 1);

    $this->post('/settings/log-retention/export/test', ['export_destination' => 'syslog_tls', 'export_address' => "tcp://127.0.0.1:{$port}", 'export_format' => 'rfc5424'])
        ->assertSessionHasNoErrors();
    $client = stream_socket_accept($server, 2);
    $frame = (string) fread($client, 65535);
    [$length, $message] = explode(' ', $frame, 2);
    expect((int) $length)->toBe(strlen($message))->and($message)->toStartWith('<109>1 ')->toContain('[magicdns@32473 stream="audit"')->toContain('MagicDNS test event');
    fclose($client);
    fclose($server);

    $file = tempnam(sys_get_temp_dir(), 'mdns');
    $this->post('/settings/log-retention/export/test', ['export_destination' => 'file', 'export_address' => $file, 'export_format' => 'cef'])->assertSessionHasNoErrors();
    expect((string) file_get_contents($file))->toStartWith('CEF:0|MagicDNS|Control Plane|')->toContain('|magicdns.test|MagicDNS test event|5|');
    unlink($file);

    $this->post('/settings/log-retention/export/test', ['export_destination' => 'syslog_tls', 'export_address' => 'tcp://127.0.0.1:1', 'export_format' => 'json'])
        ->assertSessionHasErrors('export_address');
});

it('exports new audit rows once, from where the cursor stopped', function () {
    $file = tempnam(sys_get_temp_dir(), 'mdns');
    $settings = app(LogSettings::class);
    $settings->fill(['export_enabled' => true, 'export_destination' => 'file', 'export_address' => $file, 'export_format' => 'json', 'export_streams' => ['audit'], 'export_cursors' => []])->save();
    activity()->log('before export');

    ExportLogsJob::dispatchSync(); // starts at the current end
    activity()->log('zone changed for export');
    ExportLogsJob::dispatchSync();
    ExportLogsJob::dispatchSync();

    $lines = array_values(array_filter(explode("\n", (string) file_get_contents($file))));
    expect($lines)->toHaveCount(1)->and(json_decode($lines[0], true))->toMatchArray(['stream' => 'audit', 'message' => 'zone changed for export']);
    unlink($file);
});

it('edits retention and export settings, resetting the cursors on a new destination', function () {
    app(LogSettings::class)->fill(['export_cursors' => ['audit' => 'x']])->save();

    $this->put('/settings/log-retention', [
        'query_retention_days' => 120, 'audit_retention_days' => 365, 'log_sensitive_reads' => true, 'system_retention_days' => 14,
        'export_enabled' => true, 'export_destination' => 'http_json', 'export_address' => 'not a url', 'export_format' => 'json', 'export_streams' => ['audit'],
    ])->assertSessionHasErrors(['query_retention_days', 'export_address']);
    $this->put('/settings/log-retention', [
        'query_retention_days' => 30, 'audit_retention_days' => 365, 'log_sensitive_reads' => true, 'system_retention_days' => 14,
        'export_enabled' => true, 'export_destination' => 'http_json', 'export_address' => 'https://siem.test/in', 'export_format' => 'cef', 'export_streams' => ['audit', 'access'],
    ])->assertSessionHasNoErrors();

    $this->get('/settings/log-retention')->assertInertia(fn ($page) => $page->component('Telemetry::LogSettings', false)
        ->where('settings.query_retention_days', 30)->where('settings.export_format', 'cef')->where('settings.log_sensitive_reads', true)->where('exportCursors', []));
});
