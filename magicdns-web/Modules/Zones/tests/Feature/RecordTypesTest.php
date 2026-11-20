<?php

declare(strict_types=1);

use Modules\Core\Enums\Role;
use Modules\Zones\Models\Record;
use Modules\Zones\Models\Zone;

function nativeZone(string $name = 'corp.test'): Zone
{
    test()->post('/zones', ['name' => $name, 'soa_primary_ns' => "ns1.{$name}", 'soa_admin_email' => "hostmaster@{$name}"]);

    return Zone::query()->where('name', rtrim($name, '.').'.')->sole();
}

beforeEach(fn () => $this->actingAs(userWithRole(Role::Admin)));

it('accepts each docs/14 §3 type in its presentation format and normalizes it', function (string $type, string $name, string $content, ?int $priority, string $stored) {
    $zone = nativeZone();

    $this->post("/zones/{$zone->id}/records", compact('type', 'name', 'content', 'priority'))->assertSessionHasNoErrors();

    expect($zone->records()->where('type', $type)->sole()->content)->toBe($stored);
})->with([
    'SRV' => ['SRV', '_sip._tcp', '5 5060 SIP.corp.test', 10, '5 5060 sip.corp.test.'],
    'CAA' => ['CAA', '@', '0 ISSUE "letsencrypt.org"', null, '0 issue "letsencrypt.org"'],
    'PTR' => ['PTR', 'host', 'www.corp.test', null, 'www.corp.test.'],
    'NAPTR' => ['NAPTR', '@', '100 10 "u" "E2U+sip" "!^.*$!sip:info@corp.test!" .', null, '100 10 "U" "E2U+sip" "!^.*$!sip:info@corp.test!" .'],
    'DS' => ['DS', 'child', '12345 13 2 '.str_repeat('ab', 32), null, '12345 13 2 '.str_repeat('AB', 32)],
    'DNSKEY' => ['DNSKEY', '@', '257 3 13 '.base64_encode(str_repeat('k', 64)), null, '257 3 13 '.base64_encode(str_repeat('k', 64))],
    'TLSA' => ['TLSA', '_443._tcp.www', '3 1 1 '.str_repeat('0f', 32), null, '3 1 1 '.str_repeat('0F', 32)],
    'SSHFP' => ['SSHFP', 'host', '4 2 '.str_repeat('9a', 32), null, '4 2 '.str_repeat('9A', 32)],
    'SVCB' => ['SVCB', '_dns', '1 dns.corp.test alpn="dot" port=853', null, '1 dns.corp.test. alpn=dot port=853'],
    'HTTPS' => ['HTTPS', '@', '1 . alpn=h3,h2 ipv4hint=192.0.2.1 no-default-alpn', null, '1 . alpn=h3,h2 ipv4hint=192.0.2.1 no-default-alpn'],
    'ALIAS' => ['ALIAS', '@', 'lb.cdn.example', null, 'lb.cdn.example.'],
]);

it('refuses malformed content and owners', function (string $type, string $name, string $content, string $field) {
    $zone = nativeZone();

    $this->post("/zones/{$zone->id}/records", ['type' => $type, 'name' => $name, 'content' => $content, 'priority' => 10])
        ->assertSessionHasErrors($field);
})->with([
    'SRV without port' => ['SRV', '_sip._tcp', '5 sip.corp.test.', 'content'],
    'SRV plain owner' => ['SRV', 'sip', '5 5060 sip.corp.test.', 'name'],
    'CAA flags > 255' => ['CAA', '@', '256 issue "ca.test"', 'content'],
    'CAA bad iodef' => ['CAA', '@', '0 iodef "not-a-url"', 'content'],
    'NAPTR unquoted' => ['NAPTR', '@', '100 10 u E2U+sip x .', 'content'],
    'DS wrong digest length' => ['DS', 'child', '12345 13 2 abcd', 'content'],
    'DS at apex' => ['DS', '@', '12345 13 2 '.str_repeat('ab', 32), 'name'],
    'DNSKEY protocol 4' => ['DNSKEY', '@', '257 4 13 AAAA', 'content'],
    'TLSA usage 4' => ['TLSA', '_443._tcp', '4 1 1 '.str_repeat('0f', 32), 'content'],
    'TLSA plain owner' => ['TLSA', 'www', '3 1 1 '.str_repeat('0f', 32), 'name'],
    'SSHFP odd hex' => ['SSHFP', 'host', '4 2 abc', 'content'],
    'SVCB alias mode with params' => ['SVCB', '@', '0 svc.corp.test. alpn=h2', 'content'],
    'HTTPS unknown key' => ['HTTPS', '@', '1 . colour=blue', 'content'],
    'HTTPS bad ipv6hint' => ['HTTPS', '@', '1 . ipv6hint=192.0.2.1', 'content'],
    'unbalanced quote' => ['CAA', '@', '0 issue "ca.test', 'content'],
]);

it('enforces the ALIAS rules', function () {
    $zone = nativeZone();
    $records = "/zones/{$zone->id}/records";

    $this->post($records, ['type' => 'ALIAS', 'name' => '@', 'content' => 'lb.cdn.example'])->assertSessionHasNoErrors();
    $this->post($records, ['type' => 'A', 'name' => '@', 'content' => '192.0.2.1'])->assertSessionHasErrors('name');
    $this->post($records, ['type' => 'ALIAS', 'name' => '@', 'content' => 'other.cdn.example'])->assertSessionHasErrors('name');
    $this->post($records, ['type' => 'A', 'name' => 'www', 'content' => '192.0.2.1']);
    $this->post($records, ['type' => 'ALIAS', 'name' => 'www', 'content' => 'lb.cdn.example'])->assertSessionHasErrors('name');

    $this->post("/zones/{$zone->id}/dnssec", ['enabled' => true])->assertSessionHasErrors('dnssec');
    expect($zone->fresh()->dnssec_enabled)->toBeFalse();

    $zone->records()->where('type', 'ALIAS')->delete();
    $this->post("/zones/{$zone->id}/dnssec", ['enabled' => true])->assertSessionHasNoErrors();
    $this->post($records, ['type' => 'ALIAS', 'name' => 'cdn', 'content' => 'lb.cdn.example'])->assertSessionHasErrors('type');
});

it('creates, moves and deletes the PTR of an A record in the most specific reverse zone of its view', function () {
    $zone = nativeZone();
    nativeZone('2.0.192.in-addr.arpa');
    $specific = nativeZone('1.2.0.192.in-addr.arpa');
    $records = "/zones/{$zone->id}/records";

    $this->post($records, ['type' => 'A', 'name' => 'www', 'content' => '192.0.2.1', 'ptr' => true])->assertSessionHasNoErrors();
    $a = $zone->records()->where('type', 'A')->sole();
    $ptr = Record::query()->where('ptr_for_record_id', $a->id)->sole();
    expect([$ptr->zone_id, $ptr->name, $ptr->content])->toBe([$specific->id, '1.2.0.192.in-addr.arpa.', 'www.corp.test.'])
        ->and($specific->fresh()->revisions()->latest('serial')->first()->snapshot['records'])->toContainEqual(
            ['name' => '1.2.0.192.in-addr.arpa.', 'type' => 'PTR', 'content' => 'www.corp.test.', 'ttl' => 300, 'priority' => null]);

    // The UI toggle omits `ptr`: the linked PTR follows the edit.
    $this->put("{$records}/{$a->id}", ['type' => 'A', 'name' => 'web', 'content' => '192.0.2.1']);
    expect($ptr->fresh()->content)->toBe('web.corp.test.');

    $this->delete("{$records}/{$a->id}");
    expect(Record::query()->whereKey($ptr->id)->exists())->toBeFalse();
});

it('warns and creates nothing when no reverse zone covers the address', function () {
    $zone = nativeZone();

    $this->post("/zones/{$zone->id}/records", ['type' => 'AAAA', 'name' => 'v6', 'content' => '2001:db8::1', 'ptr' => true])
        ->assertSessionHasNoErrors()
        ->assertInertiaFlash('recordWarnings.0', __('No reverse zone in this view covers :ip; PTR not created.', ['ip' => '2001:db8::1']));

    expect(Record::query()->where('type', 'PTR')->exists())->toBeFalse();
});
