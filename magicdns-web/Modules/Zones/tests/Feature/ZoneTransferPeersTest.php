<?php

declare(strict_types=1);

use Illuminate\Validation\ValidationException;
use Modules\Core\Support\Secrets;
use Modules\Zones\Actions\CreateTsigKeyAction;
use Modules\Zones\Actions\CreateZoneAction;
use Modules\Zones\Contracts\ZoneTransferPeers;
use Modules\Zones\Data\ZoneData;
use Modules\Zones\Enums\TsigAlgorithm;
use Modules\Zones\Models\TsigKey;
use Modules\Zones\Models\Zone;

it('grants a secondary peer the transfer with its TSIG key, idempotently, and revokes it', function () {
    $zone = app(CreateZoneAction::class)->handle(new ZoneData(name: 'peer.test', soa_primary_ns: 'ns.example.net', soa_admin_email: 'hostmaster@peer.test'));
    $peers = app(ZoneTransferPeers::class);
    $secret = base64_encode(random_bytes(32));
    $serial = $zone->refresh()->serial;

    expect($peers->grant('peer.test.', '192.0.2.53', 'bind-node', 'hmac-sha256', $secret))->toBeTrue();
    $zone->refresh();
    $key = TsigKey::query()->sole();
    expect($zone->transfer_allow)->toBe(['192.0.2.53/32'])
        ->and($zone->also_notify)->toBe(['192.0.2.53'])
        ->and($zone->transfer_tsig_key_id)->toBe($key->id)
        ->and($key->name)->toBe('bind-node.')
        ->and(Secrets::decrypt($key->secret, 'tsig:'.$key->id))->toBe(base64_decode($secret))
        ->and($zone->serial)->toBeGreaterThan($serial);

    // Same grant again: nothing changes, no new revision.
    $serial = $zone->serial;
    expect($peers->grant('peer.test', '192.0.2.53', 'bind-node.', 'hmac-sha256', $secret))->toBeFalse()
        ->and($zone->refresh()->serial)->toBe($serial);

    // Same key name with another secret, or a zone already bound to another key: refused.
    expect(fn () => $peers->grant('peer.test', '192.0.2.54', 'bind-node', 'hmac-sha256', base64_encode(random_bytes(32))))->toThrow(ValidationException::class);
    $other = app(CreateTsigKeyAction::class)->handle('other.key', TsigAlgorithm::HmacSha256)['secret'];
    expect(fn () => $peers->grant('peer.test', '192.0.2.54', 'other.key', 'hmac-sha256', $other))->toThrow(ValidationException::class)
        ->and(fn () => $peers->grant('missing.test', '192.0.2.54', 'bind-node', 'hmac-sha256', $secret))->toThrow(ValidationException::class);

    expect($peers->revoke('peer.test.', '192.0.2.53'))->toBeTrue()
        ->and(Zone::query()->find($zone->id))->transfer_allow->toBe([])->also_notify->toBe([])->transfer_tsig_key_id->toBe($key->id)
        ->and($peers->revoke('peer.test.', '192.0.2.53'))->toBeFalse()
        ->and($peers->revoke('missing.test.', '192.0.2.53'))->toBeFalse();
});
