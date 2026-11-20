<?php

declare(strict_types=1);

use App\Models\User;
use Modules\Core\Enums\Role;
use Modules\Core\Models\Team;
use Modules\Zones\Models\Record;
use Modules\Zones\Models\Zone;

function nativeZone(string $name = 'corp.test'): Zone
{
    test()->post('/zones', ['name' => $name, 'soa_primary_ns' => "ns1.{$name}", 'soa_admin_email' => "hostmaster@{$name}"]);

    return Zone::query()->where('name', rtrim($name, '.').'.')->sole();
}

/**
 * Raw input → stored content of each docs/14 §3 type. The stored side is docs/fixtures/record_types.json, which the
 * node encoder tests read (magic-dns-core::encode), so both ends agree on the same normalized data.
 *
 * @return array<string, array{string, string, string, int|null, string}> [type, owner, raw content, priority, stored]
 */
function recordSamples(): array
{
    $key = base64_encode(str_repeat('k', 64));

    return [
        'SRV' => ['SRV', '_sip._tcp', '5 5060 SIP.corp.test', 10, '5 5060 sip.corp.test.'],
        'CAA' => ['CAA', '@', '0 ISSUE "letsencrypt.org"', null, '0 issue "letsencrypt.org"'],
        'PTR' => ['PTR', 'host', 'www.corp.test', null, 'www.corp.test.'],
        'NAPTR' => ['NAPTR', '@', '100 10 "u" "E2U+sip" "!^.*$!sip:info@corp.test!" .', null, '100 10 "U" "E2U+sip" "!^.*$!sip:info@corp.test!" .'],
        'DS' => ['DS', 'child', '12345 13 2 '.str_repeat('ab', 32), null, '12345 13 2 '.str_repeat('AB', 32)],
        // Missing padding is added (the node decodes strict, padded base64).
        'DNSKEY' => ['DNSKEY', '@', '257 3 13 '.rtrim($key, '='), null, "257 3 13 {$key}"],
        'TLSA' => ['TLSA', '_443._tcp.www', '3 1 1 '.str_repeat('0f', 32), null, '3 1 1 '.str_repeat('0F', 32)],
        'SSHFP' => ['SSHFP', 'host', '4 2 '.str_repeat('9a', 32), null, '4 2 '.str_repeat('9A', 32)],
        // SvcParams in ascending key order (RFC 9460 §2.2), values unquoted, mandatory sorted.
        'SVCB' => ['SVCB', '_dns', '1 dns.corp.test port=0853 alpn="dot" mandatory=port,alpn', null, '1 dns.corp.test. mandatory=alpn,port alpn=dot port=853'],
        'HTTPS' => ['HTTPS', '@', '1 . key65=abc ech=AEk ipv4hint=192.0.2.1 alpn=h3,h2 no-default-alpn', null, '1 . alpn=h3,h2 no-default-alpn ipv4hint=192.0.2.1 ech=AEk= key65=abc'],
        'ALIAS' => ['ALIAS', '@', 'lb.cdn.example', null, 'lb.cdn.example.'],
    ];
}

beforeEach(fn () => $this->actingAs(userWithRole(Role::Admin)));

it('accepts each docs/14 §3 type in its presentation format and normalizes it', function (string $type, string $name, string $content, ?int $priority, string $stored) {
    $zone = nativeZone();

    $this->post("/zones/{$zone->id}/records", compact('type', 'name', 'content', 'priority'))->assertSessionHasNoErrors();

    expect($zone->records()->where('type', $type)->sole()->content)->toBe($stored);
})->with(recordSamples());

it('ships the normalized samples in docs/fixtures/record_types.json', function () {
    $fixture = json_decode((string) file_get_contents(base_path('../docs/fixtures/record_types.json')), true, flags: JSON_THROW_ON_ERROR);

    expect($fixture)->toBe(array_values(array_map(
        fn (array $s): array => ['type' => $s[0], 'content' => $s[4], 'priority' => $s[3]],
        recordSamples(),
    )));
});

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
    'DNSKEY not base64' => ['DNSKEY', '@', '257 3 13 A', 'content'],
    'DNSKEY spare bits set' => ['DNSKEY', '@', '257 3 13 AEn', 'content'],
    'HTTPS bad ech' => ['HTTPS', '@', '1 . ech=AEn', 'content'],
    'HTTPS named key as number' => ['HTTPS', '@', '1 . key3=443', 'content'],
    'HTTPS key65535' => ['HTTPS', '@', '1 . key65535=x', 'content'],
    'HTTPS ; in value' => ['HTTPS', '@', '1 . alpn=h2;h3', 'content'],
    'HTTPS ( in value' => ['HTTPS', '@', '1 . key65=a(b', 'content'],
    'HTTPS blank in quoted value' => ['HTTPS', '@', '1 . alpn="h2 h3"', 'content'],
    'HTTPS duplicate key' => ['HTTPS', '@', '1 . port=1 key3=2', 'content'],
    'HTTPS mandatory repeats' => ['HTTPS', '@', '1 . mandatory=alpn,alpn alpn=h2', 'content'],
    'HTTPS mandatory key absent' => ['HTTPS', '@', '1 . mandatory=alpn,port alpn=h2', 'content'],
    'HTTPS backslash in value' => ['HTTPS', '@', '1 . alpn=h2\,h3', 'content'],
]);

it('enforces the ALIAS rules', function () {
    $zone = nativeZone();
    $records = "/zones/{$zone->id}/records";

    $this->post($records, ['type' => 'ALIAS', 'name' => '@', 'content' => 'lb.cdn.example'])->assertSessionHasNoErrors();
    $this->post($records, ['type' => 'A', 'name' => '@', 'content' => '192.0.2.1'])->assertSessionHasErrors('name');
    $this->post($records, ['type' => 'ALIAS', 'name' => '@', 'content' => 'other.cdn.example'])->assertSessionHasErrors('name');
    $this->post($records, ['type' => 'A', 'name' => 'www', 'content' => '192.0.2.1']);
    $this->post($records, ['type' => 'ALIAS', 'name' => 'www', 'content' => 'lb.cdn.example'])->assertSessionHasErrors('name');

    // No self-target and no chains, whichever ALIAS comes first.
    $this->post($records, ['type' => 'ALIAS', 'name' => 'self', 'content' => 'self.corp.test.'])->assertSessionHasErrors('content');
    $this->post($records, ['type' => 'ALIAS', 'name' => 'next', 'content' => 'corp.test.'])->assertSessionHasErrors('content');
    $this->post($records, ['type' => 'ALIAS', 'name' => 'first', 'content' => 'second.corp.test.'])->assertSessionHasNoErrors();
    $this->post($records, ['type' => 'ALIAS', 'name' => 'second', 'content' => 'edge.example.'])->assertSessionHasErrors('content');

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

it('disables the linked PTR with its A record and never takes over a PTR that names another host', function () {
    $zone = nativeZone();
    $reverse = nativeZone('2.0.192.in-addr.arpa');
    $records = "/zones/{$zone->id}/records";

    $this->post($records, ['type' => 'A', 'name' => 'www', 'content' => '192.0.2.1', 'ptr' => true]);
    $a = $zone->records()->where('type', 'A')->sole();
    $this->put("{$records}/{$a->id}", ['type' => 'A', 'name' => 'www', 'content' => '192.0.2.1', 'disabled' => true]);
    expect(Record::query()->where('ptr_for_record_id', $a->id)->sole()->disabled)->toBeTrue();
    $this->put("{$records}/{$a->id}", ['type' => 'A', 'name' => 'www', 'content' => '192.0.2.1', 'disabled' => false]);
    expect(Record::query()->where('ptr_for_record_id', $a->id)->sole()->disabled)->toBeFalse();

    $this->post("/zones/{$reverse->id}/records", ['type' => 'PTR', 'name' => '9', 'content' => 'printer.corp.test.']);
    $this->post($records, ['type' => 'A', 'name' => 'host', 'content' => '192.0.2.9', 'ptr' => true])
        ->assertInertiaFlash('recordWarnings.0', __('A PTR for :ip already exists (:target); not changed.', ['ip' => '192.0.2.9', 'target' => 'printer.corp.test.']));
    expect($reverse->records()->where('name', '9.2.0.192.in-addr.arpa.')->sole()->only('content', 'ptr_for_record_id'))
        ->toBe(['content' => 'printer.corp.test.', 'ptr_for_record_id' => null]);
});

it('touches the PTR only when the actor may manage records of the reverse zone', function () {
    $zone = nativeZone();
    $reverse = nativeZone('2.0.192.in-addr.arpa');
    $records = "/zones/{$zone->id}/records";
    $this->post($records, ['type' => 'A', 'name' => 'www', 'content' => '192.0.2.1', 'ptr' => true]);
    $a = $zone->records()->where('type', 'A')->sole();
    $ptr = Record::query()->where('ptr_for_record_id', $a->id)->sole();

    // Operator of a team scoped to corp.test only.
    $operator = User::factory()->create();
    $team = Team::query()->create(['name' => 'corp']);
    $team->users()->attach($operator->id, ['role' => Role::Operator->value]);
    $team->teamScopes()->create(['scope_type' => 'zone', 'scope_id' => $zone->id]);
    $this->actingAs($operator);
    $denied = __('You cannot manage records of the reverse zone :zone; its PTR was not changed.', ['zone' => $reverse->name]);

    $this->post($records, ['type' => 'A', 'name' => 'app', 'content' => '192.0.2.2', 'ptr' => true])
        ->assertSessionHasNoErrors()->assertInertiaFlash('recordWarnings.0', $denied);
    $this->put("{$records}/{$a->id}", ['type' => 'A', 'name' => 'web', 'content' => '192.0.2.1'])->assertInertiaFlash('recordWarnings.0', $denied);
    $this->delete("{$records}/{$a->id}")->assertInertiaFlash('recordWarnings.0', $denied);

    expect($reverse->records()->where('type', 'PTR')->get()->map->only('id', 'content', 'ptr_for_record_id')->all())
        ->toBe([['id' => $ptr->id, 'content' => 'www.corp.test.', 'ptr_for_record_id' => null]]);
});

it('deletes the PTRs of a deleted zone, keeping (unlinked) those in reverse zones the actor may not manage', function () {
    $reverse = nativeZone('2.0.192.in-addr.arpa');
    $zone = nativeZone();
    $this->post("/zones/{$zone->id}/records", ['type' => 'A', 'name' => 'www', 'content' => '192.0.2.1', 'ptr' => true]);
    $this->post("/zones/{$zone->id}/records", ['type' => 'A', 'name' => 'app', 'content' => '192.0.2.2', 'ptr' => true]);
    $serial = $reverse->fresh()->serial;

    $this->delete("/zones/{$zone->id}")->assertRedirect();
    expect($reverse->records()->where('type', 'PTR')->exists())->toBeFalse()
        ->and($reverse->revisions()->where('serial', '>', $serial)->count())->toBe(1); // one revision, not one per PTR

    // Operator of a team scoped to the forward zone only: the PTR stays, unlinked.
    $other = nativeZone('corp2.test');
    $this->post("/zones/{$other->id}/records", ['type' => 'A', 'name' => 'www', 'content' => '192.0.2.3', 'ptr' => true]);
    $operator = User::factory()->create();
    $team = Team::query()->create(['name' => 'corp2']);
    $team->users()->attach($operator->id, ['role' => Role::Operator->value]);
    $team->teamScopes()->create(['scope_type' => 'zone', 'scope_id' => $other->id]);

    apiAs($operator, ['zones:write'])->deleteJson("/api/v1/zones/{$other->id}")->assertOk()
        ->assertJsonPath('meta.warnings.0', __('You cannot manage records of the reverse zone :zone; its PTR was not changed.', ['zone' => $reverse->name]));
    expect($reverse->records()->where('type', 'PTR')->sole()->only('content', 'ptr_for_record_id'))
        ->toBe(['content' => 'www.corp2.test.', 'ptr_for_record_id' => null]);
});
