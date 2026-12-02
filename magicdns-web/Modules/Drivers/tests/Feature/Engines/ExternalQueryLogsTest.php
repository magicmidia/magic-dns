<?php

declare(strict_types=1);

use Illuminate\Support\Facades\Http;
use Modules\Drivers\Engines\AdGuard\AdGuardDriver;
use Modules\Drivers\Engines\PiHole\PiHoleDriver;
use Modules\Drivers\Support\DriverConnection;

it('pages the AdGuard query log back to the cursor and maps each entry', function () {
    Http::fake(['http://agh.test:3000/control/querylog*' => Http::sequence()
        ->push(['oldest' => '2026-12-02T10:00:01Z', 'data' => [
            ['time' => '2026-12-02T10:00:03.5Z', 'client' => '192.0.2.7', 'client_proto' => 'doh', 'question' => ['name' => 'Ads.Example', 'type' => 'A'],
                'status' => 'NOERROR', 'reason' => 'FilteredBlackList', 'elapsedMs' => '0.25', 'rules' => [['text' => '||ads.example^']],
                'answer' => [['type' => 'A', 'value' => '0.0.0.0']]],
            ['time' => '2026-12-02T10:00:02Z', 'client' => '192.0.2.8', 'question' => ['name' => 'www.example', 'type' => 'AAAA'], 'status' => 'NOERROR', 'reason' => 'NotFilteredNotFound', 'cached' => true],
        ]])
        ->push(['oldest' => '2026-12-02T09:59:00Z', 'data' => [
            ['time' => '2026-12-02T10:00:00Z', 'client' => '192.0.2.9', 'question' => ['name' => 'seen.example', 'type' => 'A'], 'status' => 'NOERROR'],
        ]]),
    ]);
    $driver = new AdGuardDriver(new DriverConnection('adguard', 'n1', 'http://agh.test:3000', ['username' => 'u', 'password' => 'p']));

    $page = $driver->fetchQueryLogs('2026-12-02T10:00:00.000000Z');

    expect($page->cursor)->toBe('2026-12-02T10:00:03.500000Z')
        ->and(array_column($page->rows, 'qname'))->toBe(['www.example.', 'ads.example.'])
        ->and($page->rows[0]['source'])->toBe('cache')
        ->and($page->rows[1])->toMatchArray(['source' => 'blocked', 'protocol' => 'doh', 'latency_us' => 250,
            'matched_rule' => '||ads.example^', 'answers' => ['0.0.0.0'], 'client_ip' => '192.0.2.7']);
});

it('maps Pi-hole FTL queries and keeps the cursor past the last id', function () {
    $row = PiHoleDriver::queryLog(['id' => 9, 'time' => 1764669600.25, 'type' => 'A', 'domain' => 'tracker.example', 'status' => 'GRAVITY',
        'client' => ['ip' => '192.0.2.5'], 'reply' => ['type' => 'NXDOMAIN', 'time' => 0.0012], 'list_id' => 3, 'ede' => ['code' => 15]]);

    expect($row)->toMatchArray(['qname' => 'tracker.example.', 'source' => 'blocked', 'rcode' => 'NXDOMAIN', 'latency_us' => 1200,
        'matched_rule' => 'pihole:list:3', 'ede_code' => 15, 'logged_at' => '2025-12-02T10:00:00.250000Z']);
});
