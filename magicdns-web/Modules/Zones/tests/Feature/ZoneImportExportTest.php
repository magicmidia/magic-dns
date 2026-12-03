<?php

declare(strict_types=1);

use Illuminate\Validation\ValidationException;
use Modules\Core\Enums\Role;
use Modules\Zones\Models\Zone;
use Modules\Zones\Support\BindZoneParser;
use Modules\Zones\Support\ZoneFile;

const BIND_FILE = <<<'ZONE'
$ORIGIN corp.test.
$TTL 1h
@   IN  SOA ns1 host\.master.corp.test. (
        2026010101 ; serial
        7200 900 1w 300 )
    IN  NS  ns1
ns1     300 IN A 192.0.2.53   ; same-line comment
www     IN 600 A 192.0.2.10
        AAAA 2001:db8::10
mail.corp.test. MX 10 mx
txt     TXT "say \"hi\"" "; not a comment" "\065BC"
_sip._tcp SRV 5 10 5060 sip
@       DNSKEY 257 3 13 AAAA
ZONE;

it('parses RFC 1035 master files: directives, parentheses, relative names, omitted owner/TTL/class, escapes', function () {
    $parsed = BindZoneParser::parse(BIND_FILE, null, 300);
    $records = collect($parsed['records'])->map(fn (array $r) => [$r['name'], $r['type'], $r['content'], $r['ttl'], $r['priority'], $r['line']])->all();

    expect($parsed['name'])->toBe('corp.test.')
        ->and($parsed['soa'])->toBe(['primary_ns' => 'ns1.corp.test.', 'admin_email' => 'host.master@corp.test', 'serial' => 2026010101,
            'refresh' => 7200, 'retry' => 900, 'expire' => 604800, 'minimum' => 300])
        ->and($records)->toBe([
            ['corp.test.', 'NS', 'ns1.corp.test.', 3600, null, 6],
            ['ns1.corp.test.', 'A', '192.0.2.53', 300, null, 7],
            ['www.corp.test.', 'A', '192.0.2.10', 600, null, 8],
            ['www.corp.test.', 'AAAA', '2001:db8::10', 3600, null, 9],
            ['mail.corp.test.', 'MX', 'mx.corp.test.', 3600, 10, 10],
            ['txt.corp.test.', 'TXT', 'say "hi"; not a commentABC', 3600, null, 11],
            ['_sip._tcp.corp.test.', 'SRV', '10 5060 sip.corp.test.', 3600, 5, 12],
            ['corp.test.', 'DNSKEY', '257 3 13 AAAA', 3600, null, 13],
        ]);

    // DNSSEC-generated types never reach the zone.
    expect(collect(ZoneFile::parse('bind', BIND_FILE, null, 300)['records'])->pluck('type')->contains('DNSKEY'))->toBeFalse();
});

it('refuses $INCLUDE, $GENERATE and unbalanced input with the line number', function (string $text, int $line, string $message, array $replace) {
    expect(fn () => BindZoneParser::parse($text, 'corp.test.', 300))
        ->toThrow(fn (ValidationException $e) => expect($e->errors()['content'][0])
            ->toBe(__('Line :line: :message', ['line' => (string) $line, 'message' => __($message, $replace)])));
})->with([
    ['www A 192.0.2.1'."\n".'$INCLUDE other.zone', 2, ':directive is not supported.', ['directive' => '$INCLUDE']],
    ['$GENERATE 1-10 host$ A 192.0.2.$', 1, ':directive is not supported.', ['directive' => '$GENERATE']],
    ['www TXT "open', 1, 'Unterminated quoted string.', []],
    ["@ SOA ns1 h ( 1 2 3 4 5\nwww A 192.0.2.1", 1, 'Unbalanced parentheses.', []],
    // A ~12 000-character token once hit the PCRE JIT stack limit and silently cut the file.
    ["www A 192.0.2.1\nbig TXT \"".str_repeat('x', 12000).'"', 2, 'Field longer than :max characters.', ['max' => '4096']],
    ["www A 192.0.2.1\nff A\f192.0.2.2", 2, 'Unexpected character (code :code).', ['code' => '12']],
    ['www TXT abc\\', 1, 'Unexpected character (code :code).', ['code' => '92']],
]);

it('keeps the SOA timers when the serial does not fit 31 bits', function () {
    expect(BindZoneParser::parse('@ SOA ns1 hostmaster 4294967295 7200 900 1w 300', 'corp.test.', 300)['soa'])
        ->toMatchArray(['refresh' => 7200, 'retry' => 900, 'expire' => 604800, 'minimum' => 300]);
});

it('refuses imports that would wipe an existing zone and needs records:write', function () {
    $api = apiAs(userWithRole(Role::Admin), ['zones:read', 'zones:write', 'records:write']);
    $api->postJson('/api/v1/zones', ['name' => 'corp.test', 'soa_primary_ns' => 'ns1.corp.test', 'soa_admin_email' => 'hostmaster@corp.test']);
    $api->postJson('/api/v1/zones/corp.test/records', ['type' => 'A', 'name' => 'www', 'content' => '192.0.2.1'])->assertCreated();
    $zone = Zone::query()->where('name', 'corp.test.')->sole();
    $count = $zone->records()->count();

    $api->postJson('/api/v1/zones/corp.test/import', ['format' => 'bind', 'content' => "\$ORIGIN other.test.\nwww A 192.0.2.9", 'dry_run' => false])
        ->assertUnprocessable()
        ->assertJsonValidationErrors(['content' => __('The file is for zone :file, not :zone.', ['file' => 'other.test.', 'zone' => 'corp.test.'])]);

    $allInvalid = ['format' => 'json', 'content' => json_encode(['records' => [['name' => 'www.other.test.', 'type' => 'A', 'content' => '192.0.2.9']]])];
    $refusal = __('None of the :count records is valid; the import will not be applied.', ['count' => '1']);
    expect($api->postJson('/api/v1/zones/corp.test/import', $allInvalid)->assertOk()->json('data.warnings'))->toContain($refusal);
    $api->postJson('/api/v1/zones/corp.test/import', [...$allInvalid, 'dry_run' => false])
        ->assertUnprocessable()->assertJsonValidationErrors(['content' => $refusal]);
    expect($zone->records()->count())->toBe($count);

    $noRecords = apiAs(userWithRole(Role::Admin), ['zones:read', 'zones:write']);
    $noRecords->postJson('/api/v1/zones/corp.test/import', ['format' => 'bind', 'content' => 'www A 192.0.2.1'])->assertForbidden();
    $noRecords->postJson('/api/v1/zones/corp.test/rollback', ['serial' => $zone->serial])->assertForbidden();
});

it('previews an import as a diff, applies it as one revision and exports it back', function () {
    $api = apiAs(userWithRole(Role::Admin), ['zones:read', 'zones:write', 'records:write']);
    $zoneId = $api->postJson('/api/v1/zones', ['name' => 'corp.test', 'soa_primary_ns' => 'ns1.corp.test', 'soa_admin_email' => 'hostmaster@corp.test'])->json('data.id');
    $serial = Zone::query()->findOrFail($zoneId)->serial;
    $body = ['format' => 'bind', 'content' => BIND_FILE."\nbad A 999.1.1.1\n"];

    $preview = $api->postJson('/api/v1/zones/corp.test/import', [...$body, 'dry_run' => true])->assertOk()
        ->assertJsonPath('data.dry_run', true)
        ->assertJsonPath('data.serial', null)
        ->assertJsonPath('data.removed', [])
        ->json('data');
    expect(collect($preview['added'])->pluck('type')->all())->toBe(['SRV', 'MX', 'A', 'TXT', 'A', 'AAAA'])
        ->and($preview['changed'])->toBe([[
            'name' => 'corp.test.', 'type' => 'NS',
            'from' => ['content' => 'ns1.corp.test.', 'ttl' => 300, 'priority' => null],
            'to' => ['content' => 'ns1.corp.test.', 'ttl' => 3600, 'priority' => null],
        ]])
        ->and($preview['warnings'])->toHaveCount(2)
        ->and($preview['warnings'][0])->toContain('DNSKEY')
        ->and($preview['warnings'][1])->toStartWith(__('Line :line: :message', ['line' => '14', 'message' => '']));
    expect(Zone::query()->findOrFail($zoneId)->serial)->toBe($serial);

    $applied = $api->postJson('/api/v1/zones/corp.test/import', [...$body, 'dry_run' => false])->assertOk()->json('data');
    $zone = Zone::query()->findOrFail($zoneId);
    expect($applied['serial'])->toBe($zone->serial)
        ->and($zone->revisions()->count())->toBe(2)
        ->and($zone->soa_refresh)->toBe(7200)
        ->and($zone->records()->count())->toBe(7);

    $exported = $api->getJson('/api/v1/zones/corp.test/export?format=bind')->assertOk()->assertJsonPath('data.format', 'bind')->json('data.content');
    expect($exported)->toContain("\$ORIGIN corp.test.\n")
        ->toContain("txt\t3600\tIN\tTXT\t\"say \\\"hi\\\"; not a commentABC\"")
        ->toContain("_sip._tcp\t3600\tIN\tSRV\t5 10 5060 sip.corp.test.");

    // Round trip: re-importing the export changes nothing.
    $again = $api->postJson('/api/v1/zones/corp.test/import', ['format' => 'bind', 'content' => $exported])->json('data');
    expect([$again['added'], $again['removed'], $again['changed']])->toBe([[], [], []]);

    $json = $api->getJson('/api/v1/zones/corp.test/export?format=json')->json('data.content');
    $api->postJson('/api/v1/zones/import', ['format' => 'json', 'content' => $json, 'name' => 'copy.test', 'dry_run' => false])
        ->assertCreated()->assertJsonPath('data.name', 'copy.test.');
    expect(Zone::query()->where('name', 'copy.test.')->sole()->records()->count())->toBe(7);
});

it('keeps the comment and the PTR link of records an import changes', function () {
    $api = apiAs(userWithRole(Role::Admin), ['zones:read', 'zones:write', 'records:write']);
    foreach (['corp.test', '2.0.192.in-addr.arpa'] as $name) {
        $api->postJson('/api/v1/zones', ['name' => $name, 'soa_primary_ns' => 'ns1.corp.test', 'soa_admin_email' => 'hostmaster@corp.test'])->assertCreated();
    }
    $api->postJson('/api/v1/zones/corp.test/records', ['type' => 'A', 'name' => 'www', 'content' => '192.0.2.1', 'comment' => 'web farm', 'ptr' => true])->assertCreated();
    $api->postJson('/api/v1/zones/corp.test/records', ['type' => 'TXT', 'name' => 'txt', 'content' => 'v=1', 'comment' => 'spf'])->assertCreated();

    $records = [['name' => 'www', 'type' => 'A', 'content' => '192.0.2.5', 'ttl' => 600], ['name' => 'txt', 'type' => 'TXT', 'content' => 'v=1', 'ttl' => 900]];
    $api->postJson('/api/v1/zones/corp.test/import', ['format' => 'json', 'content' => json_encode(['records' => $records]), 'dry_run' => false])->assertOk();

    $zone = Zone::query()->where('name', 'corp.test.')->sole();
    $www = $zone->records()->where('type', 'A')->sole();
    expect([$www->content, $www->ttl, $www->comment])->toBe(['192.0.2.5', 600, 'web farm'])
        ->and($zone->records()->where('type', 'TXT')->sole()->only('ttl', 'comment'))->toBe(['ttl' => 900, 'comment' => 'spf'])
        ->and($www->ptrRecord()->sole()->only('name', 'content', 'ttl'))->toBe(['name' => '5.2.0.192.in-addr.arpa.', 'content' => 'www.corp.test.', 'ttl' => 600]);
});

it('imports without replacing the existing records and ignoring the file SOA and apex NS (M-ZONAS)', function () {
    $api = apiAs(userWithRole(Role::Admin), ['zones:read', 'zones:write', 'records:write']);
    $zoneId = $api->postJson('/api/v1/zones', ['name' => 'corp.test', 'soa_primary_ns' => 'ns1.corp.test', 'soa_admin_email' => 'hostmaster@corp.test'])->json('data.id');
    $api->postJson('/api/v1/zones/corp.test/records', ['type' => 'A', 'name' => 'keep', 'content' => '192.0.2.1'])->assertCreated();
    $refresh = Zone::query()->findOrFail($zoneId)->soa_refresh;
    $file = "\$ORIGIN corp.test.\n@ SOA ns9 hostmaster 1 7200 900 1w 300\n@ NS ns9.other.test.\nsub NS ns.sub.corp.test.\nwww A 192.0.2.10\nkeep A 192.0.2.1\n";

    $result = $api->postJson('/api/v1/zones/corp.test/import', ['format' => 'bind', 'content' => $file, 'dry_run' => false, 'replace' => false, 'skip_soa_ns' => true])
        ->assertOk()->json('data');
    $zone = Zone::query()->findOrFail($zoneId);
    $rows = $zone->records()->get()->map(fn ($r) => $r->name.' '.$r->type->value.' '.$r->content)->sort()->values()->all();

    expect($result['removed'])->toBe([])
        ->and($zone->soa_refresh)->toBe($refresh)
        ->and($rows)->toContain('keep.corp.test. A 192.0.2.1', 'www.corp.test. A 192.0.2.10', 'sub.corp.test. NS ns.sub.corp.test.', 'corp.test. NS ns1.corp.test.')
        ->not->toContain('corp.test. NS ns9.other.test.')
        ->and(collect($rows)->filter(fn ($r) => $r === 'keep.corp.test. A 192.0.2.1'))->toHaveCount(1);
});
