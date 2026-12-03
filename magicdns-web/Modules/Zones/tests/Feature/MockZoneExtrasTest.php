<?php

declare(strict_types=1);

use Illuminate\Support\Facades\DB;
use Illuminate\Support\Str;
use Modules\Core\Enums\Role;
use Modules\Core\Settings\SecuritySettings;
use Modules\Zones\Models\EppRegistry;
use Modules\Zones\Models\TsigKey;
use Modules\Zones\Models\Zone;
use Modules\Zones\Models\ZoneChangeRequest;
use Modules\Zones\Settings\DnssecSettings;
use Modules\Zones\Support\Epp\EppTransport;

/**
 * docs/16 C26, C31, C34, C35 and C37 (Zones side).
 */
function mockZone(string $name, array $extra = []): Zone
{
    test()->actingAs(userWithRole(Role::Admin))->post('/zones', [
        'name' => $name, 'soa_primary_ns' => 'ns1.'.$name, 'soa_admin_email' => 'hostmaster@'.$name, ...$extra,
    ])->assertSessionHasNoErrors();

    return Zone::query()->where('name', $name.'.')->sole();
}

it('creates a zone from a record template with {zone} expanded and counts its usage (C26)', function () {
    $zone = mockZone('web.test', ['template' => 'Web básico']);

    expect($zone->records()->where('type', '!=', 'NS')->count())->toBeGreaterThan(0)
        ->and($zone->records()->where('content', 'like', '%{zone}%')->exists())->toBeFalse()
        ->and($zone->revisions()->count())->toBe(1);
    $this->get('/settings/zones')->assertInertia(fn ($page) => $page->component('Zones::Settings/Zones', false)
        ->where('templates', fn ($templates) => collect($templates)->firstWhere('name', 'Web básico')['usage'] === 1));

    $this->post('/zones', ['name' => 'bad.test', 'soa_primary_ns' => 'ns1.bad.test', 'template' => 'nope'])->assertSessionHasErrors('template');
});

it('keeps manual-zone edits as drafts until published, and the author cannot approve a critical change (C34)', function () {
    $zone = mockZone('manual.test', ['publish_mode' => 'manual']);
    $this->post("/zones/{$zone->id}/records", ['type' => 'A', 'name' => 'www', 'content' => '192.0.2.1'])->assertSessionHasNoErrors();
    expect($zone->revisions()->count())->toBe(1);

    $this->post("/zones/{$zone->id}/publish")->assertSessionHasNoErrors();
    expect($zone->revisions()->count())->toBe(2)
        ->and(collect($zone->revisions()->latest('serial')->first()->snapshot['records'])->pluck('type'))->toContain('A');

    $author = userWithRole(Role::Admin);
    $zone->update(['critical' => true]);
    $this->actingAs($author)->post("/zones/{$zone->id}/records", ['type' => 'A', 'name' => 'api', 'content' => '192.0.2.2']);
    $this->actingAs($author)->post("/zones/{$zone->id}/publish")->assertSessionHasNoErrors();
    $request = ZoneChangeRequest::query()->sole();
    expect($zone->revisions()->count())->toBe(2);

    $this->actingAs($author)->post("/zones/{$zone->id}/change-requests/{$request->id}/approve")->assertForbidden();
    $this->actingAs(userWithRole(Role::Admin))->post("/zones/{$zone->id}/change-requests/{$request->id}/approve")->assertSessionHasNoErrors();
    expect($request->fresh()->status)->toBe('approved')->and($zone->revisions()->count())->toBe(3);
});

it('rotates a ZSK by pre-publishing a key, exposes the zone policy and the SHA-384 DS (C35)', function () {
    $zone = mockZone('signed.test', ['dnssec' => true]);
    $this->post("/zones/{$zone->id}/dnssec/rotate", ['role' => 'zsk'])->assertSessionHasNoErrors();

    expect($zone->dnssecKeys()->where('role', 'zsk')->where('state', 'published')->count())->toBe(1);
    $ds = $zone->fresh()->dsRecords(4);
    expect($ds)->toHaveCount(1)->and($ds[0])->toMatch('/ DS \d+ 13 4 [0-9A-F]{96}$/i');

    $policy = DB::table('gw_v1_zone_dnssec_policy')->where('zone_id', $zone->id)->first();
    expect((array) $policy)->toMatchArray(['algorithm' => 13, 'key_model' => 'ksk_zsk', 'denial' => 'nsec3', 'signature_validity_days' => 14, 'resign_before_days' => 12, 'dnskey_ttl' => 3600]);

    // Frozen while signed: algorithm and key model only change on an unsigned zone.
    $this->put("/zones/{$zone->id}/dnssec/policy", ['algorithm' => 15])->assertSessionHasErrors('algorithm');
});

it('sends the DS to the registry by EPP with secDNS rem all + add (C35)', function () {
    $zone = mockZone('epp.test', ['dnssec' => true]);
    EppRegistry::query()->create(['name' => 'Registro', 'host' => 'epp.registry.test', 'port' => 700, 'username' => 'magic', 'password' => 's3cret', 'suffixes' => ['test.']]);
    $fake = new class implements EppTransport
    {
        /** @var list<string> */
        public array $sent = [];

        public function greeting(): string
        {
            return '<epp><greeting><svcMenu><svcExtension><extURI>urn:ietf:params:xml:ns:secDNS-1.1</extURI></svcExtension></svcMenu></greeting></epp>';
        }

        public function exchange(string $xml): string
        {
            $this->sent[] = $xml;

            return '<epp xmlns="urn:ietf:params:xml:ns:epp-1.0"><response><result code="1000"><msg>ok</msg></result></response></epp>';
        }

        public function close(): void {}
    };
    app()->bind(EppTransport::class, fn () => $fake);

    $this->post("/zones/{$zone->id}/dnssec/submit-ds")->assertSessionHasNoErrors();

    expect($fake->sent)->toHaveCount(3)
        ->and($fake->sent[1])->toContain('<secDNS:rem><secDNS:all>true</secDNS:all></secDNS:rem>')
        ->and($fake->sent[1])->toContain('<domain:name>epp.test</domain:name>')
        ->and($fake->sent[1])->toContain('<secDNS:alg>13</secDNS:alg>')
        ->and($zone->fresh()->ds_submitted_at)->not->toBeNull()
        ->and(EppRegistry::query()->sole()->toArray())->not->toHaveKey('password');
});

it('rotates a TSIG key, shows the secret once and republishes the zones that use it (C37)', function () {
    $key = TsigKey::query()->create(['name' => 'xfr.corp.test.', 'algorithm' => 'hmac-sha256', 'secret' => 'x']);
    $zone = mockZone('xfr.test', ['transfer_allow' => ['192.0.2.0/24'], 'tsig_key' => $key->id]);
    $serial = $zone->serial;

    $this->post("/security/tsig-keys/{$key->id}/rotate")->assertSessionHasNoErrors()->assertInertiaFlash('tsigSecret.zones', ['xfr.test.']);

    expect($zone->fresh()->serial)->toBeGreaterThan($serial)->and($key->fresh()->rotated_at)->not->toBeNull();
});

it('lists transfers of visible zones with filters (C31)', function () {
    $zone = mockZone('repl.test');
    foreach (['ixfr' => 'ok', 'sync' => 'failed'] as $kind => $status) {
        DB::table('zone_transfers')->insert([
            'id' => (string) Str::ulid(), 'zone_id' => $zone->id, 'zone_name' => $zone->name, 'kind' => $kind,
            'from_serial' => 1, 'to_serial' => 2, 'duration_ms' => 12, 'status' => $status, 'created_at' => now(),
        ]);
    }

    $this->get('/replications?kind=ixfr')->assertInertia(fn ($page) => $page->component('Zones::Replications', false)
        ->has('transfers', 1)->where('transfers.0.kind', 'ixfr')->where('transfers.0.to_serial', 2)->where('transfers.0.duration_ms', 12));
    $this->actingAs(userWithRole(Role::Viewer))->get('/replications')->assertOk();
});

it('applies the default transfer ACL and TSIG key to zones without their own and republishes them (C31)', function () {
    $key = TsigKey::query()->create(['name' => 'default-xfr.', 'algorithm' => 'hmac-sha256', 'secret' => 'x']);
    $inherits = mockZone('inherits.test');
    $own = mockZone('own.test', ['transfer_allow' => ['198.51.100.0/24']]);
    $transfer = fn (Zone $z): array => $z->revisions()->latest('serial')->first()->snapshot['transfer'];

    $this->put('/settings/transfers', ['catalog_enabled' => false, 'catalog_zone_name' => 'catalog.magicdns.', 'default_allow' => ['192.0.2.0/24'], 'default_tsig_key_id' => $key->id])
        ->assertSessionHasNoErrors();

    expect($transfer($inherits))->toMatchArray(['allow' => ['192.0.2.0/24'], 'tsig_key' => 'default-xfr.', 'allow_inherited' => true])
        ->and($transfer($own))->toMatchArray(['allow' => ['198.51.100.0/24'], 'tsig_key' => 'default-xfr.', 'allow_inherited' => false])
        ->and($inherits->fresh()->transfer_allow)->toBe([])
        ->and($inherits->fresh()->transferEnabled())->toBeTrue();
});

it('renders the zone settings screens and saves the DNSSEC defaults', function () {
    mockZone('screens.test', ['dnssec' => true]);
    foreach (['zones' => 'Zones', 'dnssec' => 'Dnssec', 'transfers' => 'Transfers', 'dns-security' => 'Security'] as $path => $page) {
        $this->get("/settings/{$path}")->assertOk()->assertInertia(fn ($p) => $p->component("Zones::Settings/{$page}", false));
    }
    $this->get('/settings/dnssec')->assertInertia(fn ($p) => $p->has('keys', 2));

    $settings = $this->get('/settings/dnssec')->viewData('page')['props']['settings'];
    $this->put('/settings/dnssec', [...$settings, 'ds_digest' => 4])->assertSessionHasNoErrors();
    expect(app(DnssecSettings::class)->ds_digest)->toBe(4);
    $this->actingAs(userWithRole(Role::Viewer))->get('/settings/dnssec')->assertForbidden();
});

it('edits the TSIG rotation period on the DNS security screen (M-CFG-SEG)', function () {
    $this->actingAs(userWithRole(Role::Admin))->put('/settings/tsig-rotation', ['days' => 0])->assertSessionHasErrors('days');
    $this->put('/settings/tsig-rotation', ['days' => 90])->assertSessionHasNoErrors();

    expect(app(SecuritySettings::class)->tsig_rotation_days)->toBe(90);
    $this->get('/settings/dns-security')->assertInertia(fn ($p) => $p->where('tsigRotationDays', 90));
    $this->actingAs(userWithRole(Role::Viewer))->put('/settings/tsig-rotation', ['days' => 30])->assertForbidden();
});

it('creates the TSIG key inline with the zone and filters zones by class (C34, D10)', function () {
    $this->actingAs(userWithRole(Role::Admin))->post('/zones', [
        'name' => 'inline.test', 'soa_primary_ns' => 'ns1.inline.test', 'transfer_allow' => ['192.0.2.0/24'],
        'tsig_key' => ['name' => 'inline-xfr', 'algorithm' => 'hmac-sha512'],
    ])->assertSessionHasNoErrors()->assertInertiaFlash('tsigSecret.name', 'inline-xfr.');
    expect(Zone::query()->where('name', 'inline.test.')->sole()->transfer_tsig_key_id)->toBe(TsigKey::query()->where('name', 'inline-xfr.')->sole()->id);

    // A failed zone creation leaves no orphan key.
    $this->post('/zones', ['name' => 'inline.test', 'soa_primary_ns' => 'ns1.inline.test', 'tsig_key' => ['name' => 'orphan']])->assertSessionHasErrors();
    expect(TsigKey::query()->where('name', 'orphan.')->exists())->toBeFalse();

    mockZone('2.0.192.in-addr.arpa');
    $this->get('/zones?class=reverse')->assertInertia(fn ($p) => $p->component('Zones::Index', false)
        ->has('zones.data', 1)->where('classCounts', ['external' => 1, 'internal' => 0, 'reverse' => 1])->has('tsigKeys', 1));
});
