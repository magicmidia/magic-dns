<?php

declare(strict_types=1);

use Illuminate\Support\Facades\DB;
use Modules\Core\Enums\Role;
use Modules\Core\Support\Secrets;
use Modules\Zones\Enums\DnssecAlgorithm;
use Modules\Zones\Enums\DnssecKeyRole;
use Modules\Zones\Jobs\MaintainDnssecJob;
use Modules\Zones\Models\DnssecKey;
use Modules\Zones\Models\Zone;
use Modules\Zones\Settings\DnssecSettings;
use Modules\Zones\Support\Dnssec;
use Modules\Zones\Support\ParentDsLookup;

beforeEach(function () {
    $this->actingAs(userWithRole(Role::Admin))->post('/zones', [
        'name' => 'corp.test', 'soa_primary_ns' => 'ns1.corp.test', 'soa_admin_email' => 'hostmaster@corp.test',
    ])->assertSessionHasNoErrors();
    $this->zone = Zone::query()->sole();
});

function gatewayKeys(Zone $zone): array
{
    return DB::select('SELECT role, state, key_tag FROM gw_v1_dnssec_keys WHERE zone_id = ? ORDER BY key_id', [$zone->id]);
}

function latestSnapshot(Zone $zone): array
{
    return json_decode(DB::selectOne('SELECT snapshot FROM gw_v1_zone_snapshot WHERE zone_id = ?', [$zone->id])->snapshot, true);
}

it('computes key tags and SHA-256 DS digests (RFC 6605 §6.1, RFC 8080 §6)', function (string $zone, DnssecAlgorithm $alg, string $key, int $tag, string $digest) {
    $rdata = Dnssec::rdata(DnssecKeyRole::Ksk, $alg, base64_decode($key));

    expect(Dnssec::keyTag($rdata))->toBe($tag)
        ->and(Dnssec::dsDigest($zone, $rdata))->toBe($digest)
        ->and(Dnssec::dsRecord(strtoupper($zone), $alg, base64_decode($key)))->toEndWith("DS {$tag} {$alg->value} 2 ".strtoupper($digest));
})->with([
    ['example.net.', DnssecAlgorithm::EcdsaP256Sha256, 'GojIhhXUN/u4v54ZQqGSnyhWJwaubCvTmeexv7bR6edbkrSqQpF64cYbcB7wNcP+e+MAnLr+Wi9xMWyQLc8NAA==', 55648, 'b4c8c1fe2e7477127b27115656ad6256f424625bf5c1e2770ce6d6e37df61d17'],
    ['example.com.', DnssecAlgorithm::Ed25519, 'l02Woi0iS8Aa25FQkUd9RMzZHJpBoRQwAQEX1SxZJA4=', 3613, '3aa5ab37efce57f737fc1627013fee07bdf241bd10f3b1964ab55c78e79a304b'],
]);

it('enables DNSSEC with KEK-wrapped keys that match their public halves', function (int $algorithm) {
    $this->post("/zones/{$this->zone->id}/dnssec", ['enabled' => true, 'algorithm' => $algorithm, 'denial' => 'nsec'])->assertSessionHasNoErrors();

    $keys = DnssecKey::query()->where('zone_id', $this->zone->id)->get();
    expect($keys->pluck('role.value')->sort()->values()->all())->toBe(['ksk', 'zsk'])
        ->and(gatewayKeys($this->zone))->toHaveCount(2)
        ->and(latestSnapshot($this->zone)['dnssec'])->toEqual(['enabled' => true, 'algorithm' => $algorithm, 'denial' => 'nsec']);

    foreach ($keys as $key) {
        $private = Secrets::decrypt($key->private_key, 'dnssec:'.$key->id);
        $public = base64_decode($key->public_key);
        if ($algorithm === 15) {
            expect(strlen($private))->toBe(32)->and(sodium_crypto_sign_publickey(sodium_crypto_sign_seed_keypair($private)))->toBe($public);
        } else {
            $pem = "-----BEGIN PRIVATE KEY-----\n".chunk_split(base64_encode($private), 64)."-----END PRIVATE KEY-----\n";
            $ec = openssl_pkey_get_details(openssl_pkey_get_private($pem))['ec'];
            expect(strlen($public))->toBe(64)->and(str_pad($ec['x'], 32, "\0", STR_PAD_LEFT).str_pad($ec['y'], 32, "\0", STR_PAD_LEFT))->toBe($public);
        }
        expect($key->key_tag)->toBe(Dnssec::keyTag(Dnssec::rdata($key->role, $key->algorithm, $public)));
    }

    apiAs(userWithRole(Role::Viewer), ['zones:read'])->getJson('/api/v1/zones/corp.test')
        ->assertJsonPath('data.dnssec', true)
        ->assertJsonPath('data.dnssec_algorithm', $algorithm)
        ->assertJsonCount(1, 'data.ds');
})->with([13, 15]);

it('rolls the ZSK every 90 days with 2-day pre-publish and retire phases', function () {
    $this->post("/zones/{$this->zone->id}/dnssec", ['enabled' => true])->assertSessionHasNoErrors();
    $oldZsk = DnssecKey::query()->where('role', 'zsk')->sole();

    $this->travel(91)->days();
    dispatch_sync(new MaintainDnssecJob);
    expect(collect(gatewayKeys($this->zone))->where('role', 'zsk')->pluck('state')->sort()->values()->all())->toBe(['active', 'published']);

    $this->travel(2)->days();
    dispatch_sync(new MaintainDnssecJob);
    $newZsk = DnssecKey::query()->where('role', 'zsk')->whereKeyNot($oldZsk->id)->sole();
    expect($newZsk->state->value)->toBe('active')
        ->and($oldZsk->fresh()->state->value)->toBe('published')
        ->and($oldZsk->fresh()->inactive_at)->not->toBeNull();

    $this->travel(2)->days();
    dispatch_sync(new MaintainDnssecJob);
    expect($oldZsk->fresh()->state->value)->toBe('retired')
        ->and(gatewayKeys($this->zone))->toHaveCount(2);
});

it('rolls the ZSK by double signature: both keys sign until the largest TTL passed', function () {
    app(DnssecSettings::class)->fill(['zsk_method' => 'double_signature'])->save();
    $this->post("/zones/{$this->zone->id}/dnssec", ['enabled' => true])->assertSessionHasNoErrors();
    $oldZsk = DnssecKey::query()->where('role', 'zsk')->sole();

    $this->travel(91)->days();
    dispatch_sync(new MaintainDnssecJob);
    expect(collect(gatewayKeys($this->zone))->where('role', 'zsk')->pluck('state')->all())->toBe(['active', 'active'])
        ->and($oldZsk->fresh()->inactive_at)->not->toBeNull();

    $this->travel(2)->days();
    dispatch_sync(new MaintainDnssecJob);
    expect($oldZsk->fresh()->state->value)->toBe('retired')
        ->and(collect(gatewayKeys($this->zone))->where('role', 'zsk'))->toHaveCount(1);
});

it('rolls the KSK by double-KSK and retires the old one after the parent publishes the new DS', function () {
    app(DnssecSettings::class)->fill(['ksk_method' => 'double_signature', 'wait_for_ds' => true])->save();
    $parentTags = [];
    app()->instance(ParentDsLookup::class, new class($parentTags) extends ParentDsLookup
    {
        /** @param  list<int>  $tags */
        public function __construct(private array &$tags) {}

        public function keyTags(string $zone): ?array
        {
            return $this->tags;
        }
    });
    $this->post("/zones/{$this->zone->id}/dnssec", ['enabled' => true])->assertSessionHasNoErrors();
    $oldKsk = DnssecKey::query()->where('role', 'ksk')->sole();

    $this->travel(366)->days();
    dispatch_sync(new MaintainDnssecJob);
    $newKsk = DnssecKey::query()->where('role', 'ksk')->whereKeyNot($oldKsk->id)->sole();
    expect($this->zone->fresh()->dsRecords())->toHaveCount(2);

    $this->travel(1)->days();
    dispatch_sync(new MaintainDnssecJob);
    expect($oldKsk->fresh()->inactive_at)->toBeNull();

    $parentTags = [$oldKsk->key_tag, $newKsk->key_tag];
    dispatch_sync(new MaintainDnssecJob);
    expect($oldKsk->fresh()->inactive_at)->not->toBeNull()
        ->and($oldKsk->fresh()->state->value)->toBe('active');

    $this->travelTo(now()->addDay()->addMinute());
    dispatch_sync(new MaintainDnssecJob);
    expect($oldKsk->fresh()->state->value)->toBe('retired')
        ->and(collect(gatewayKeys($this->zone))->where('role', 'ksk')->pluck('key_tag')->all())->toBe([$newKsk->key_tag]);
});

it('rolls the KSK by Double-DS: DS first, key swap after the parent has it, old DS withdrawn last', function () {
    app(DnssecSettings::class)->fill(['ksk_method' => 'double_ds', 'wait_for_ds' => true])->save();
    $parentTags = [];
    app()->instance(ParentDsLookup::class, new class($parentTags) extends ParentDsLookup
    {
        /** @param  list<int>  $tags */
        public function __construct(private array &$tags) {}

        public function keyTags(string $zone): ?array
        {
            return $this->tags;
        }
    });
    $this->post("/zones/{$this->zone->id}/dnssec", ['enabled' => true])->assertSessionHasNoErrors();
    $old = DnssecKey::query()->where('role', 'ksk')->sole();
    $gatewayKsks = fn () => collect(gatewayKeys($this->zone))->where('role', 'ksk')->pluck('key_tag')->all();

    $this->travel(366)->days();
    dispatch_sync(new MaintainDnssecJob);
    $new = DnssecKey::query()->where('role', 'ksk')->whereKeyNot($old->id)->sole();
    expect($new->state->value)->toBe('ds_only')->and($new->published_at)->toBeNull()
        ->and($this->zone->fresh()->dsRecords())->toHaveCount(2)
        ->and($gatewayKsks())->toBe([$old->key_tag]);

    dispatch_sync(new MaintainDnssecJob);
    expect($new->fresh()->published_at)->toBeNull();

    $parentTags = [$old->key_tag, $new->key_tag];
    dispatch_sync(new MaintainDnssecJob);
    expect($new->fresh()->published_at)->not->toBeNull()->and($gatewayKsks())->toBe([$old->key_tag]);

    $this->travelTo(now()->addDay()->addMinute());
    dispatch_sync(new MaintainDnssecJob);
    expect($new->fresh()->state->value)->toBe('active')
        ->and($old->fresh()->state->value)->toBe('ds_only')
        ->and($this->zone->fresh()->dsRecords())->toHaveCount(2)
        ->and($gatewayKsks())->toBe([$new->key_tag]);

    $this->travelTo(now()->addDay()->addMinute());
    dispatch_sync(new MaintainDnssecJob);
    expect($old->fresh()->state->value)->toBe('retired')->and($this->zone->fresh()->dsRecords())->toHaveCount(1);
});

it('re-signs a signed zone only when its latest revision is 3 days old', function () {
    $this->post("/zones/{$this->zone->id}/dnssec", ['enabled' => true])->assertSessionHasNoErrors();
    $count = fn () => $this->zone->revisions()->count();
    $before = $count();

    dispatch_sync(new MaintainDnssecJob);
    expect($count())->toBe($before);

    $this->travelTo(now()->addDays(3)->addMinute());
    dispatch_sync(new MaintainDnssecJob);
    dispatch_sync(new MaintainDnssecJob);
    $latest = $this->zone->revisions()->latest('serial')->first();
    expect($count())->toBe($before + 1)
        ->and($latest->diff_summary)->toEqual(['added' => 0, 'removed' => 0])
        ->and($latest->serial)->toBeGreaterThan($this->zone->serial);
});

it('runs the manual KSK rollover with a DS confirmation step and disables cleanly', function () {
    $base = "/zones/{$this->zone->id}/dnssec";
    $this->post($base, ['enabled' => true])->assertSessionHasNoErrors();
    $this->post("{$base}/ksk-rollover/confirm")->assertSessionHasErrors('dnssec');

    $this->post("{$base}/ksk-rollover")->assertSessionHasNoErrors();
    expect($this->zone->fresh()->dsRecords())->toHaveCount(2);
    $this->post("{$base}/ksk-rollover")->assertSessionHasErrors('dnssec');

    $newest = DnssecKey::query()->where('role', 'ksk')->orderByDesc('created_at')->orderByDesc('id')->first();
    $this->post("{$base}/ksk-rollover/confirm")->assertSessionHasNoErrors();
    expect(collect(gatewayKeys($this->zone))->where('role', 'ksk')->pluck('key_tag')->all())->toBe([$newest->key_tag]);

    $this->post($base, ['enabled' => true, 'algorithm' => 15])->assertSessionHasErrors('algorithm');
    $this->post($base, ['enabled' => false])->assertSessionHasNoErrors();
    expect(gatewayKeys($this->zone))->toBe([])
        ->and(latestSnapshot($this->zone)['dnssec']['enabled'])->toBeFalse();

    $this->actingAs(userWithRole(Role::Viewer))->post($base, ['enabled' => true])->assertForbidden();
});

it('enables DNSSEC through the API', function () {
    apiAs(userWithRole(Role::Operator), ['zones:write'])->postJson('/api/v1/zones/corp.test/dnssec', ['enabled' => true, 'algorithm' => 15])
        ->assertOk()
        ->assertJsonPath('data.dnssec', true)
        ->assertJsonPath('data.dnssec_algorithm', 15)
        ->assertJsonPath('data.dnssec_denial', 'nsec3');
});
