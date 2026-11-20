<?php

declare(strict_types=1);

use Illuminate\Support\Facades\Http;
use Modules\Drivers\Data\ZoneDTO;
use Modules\Drivers\Engines\Bind9\Bind9Driver;
use Modules\Drivers\Engines\Bind9\BindSsh;
use Modules\Drivers\Engines\Bind9\Rndc;
use Modules\Drivers\Engines\Bind9\SoaUpdate;
use Modules\Drivers\Engines\Bind9\ZoneDiff;
use Modules\Drivers\Engines\Bind9\ZonesConf;
use Modules\Drivers\Support\DriverConnection;
use Modules\Drivers\Support\DriverException;
use Modules\Zones\Contracts\ZoneTransferPeers;
use NetDNS2\Data\Text;
use NetDNS2\RR;

function bindZone(int $serial = 2026112001, array $extra = []): ZoneDTO
{
    return ZoneDTO::fromSnapshot('corp.test.', $serial, [
        'type' => 'native',
        'soa' => ['primary_ns' => 'ns1.corp.test.', 'admin_email' => 'host.master@corp.test', 'refresh' => 3600, 'retry' => 600, 'expire' => 1209600, 'minimum' => 300],
        'records' => [
            ['name' => 'corp.test.', 'type' => 'NS', 'content' => 'ns1.corp.test.', 'ttl' => 300, 'priority' => null],
            ['name' => 'ns1.corp.test.', 'type' => 'A', 'content' => '192.0.2.1', 'ttl' => 300, 'priority' => null],
            ['name' => 'www.corp.test.', 'type' => 'A', 'content' => '192.0.2.10', 'ttl' => 60, 'priority' => null],
            ['name' => 'v6.corp.test.', 'type' => 'AAAA', 'content' => '2001:db8::10', 'ttl' => 60, 'priority' => null],
            ['name' => 'corp.test.', 'type' => 'MX', 'content' => 'mail.corp.test.', 'ttl' => 300, 'priority' => 10],
            ['name' => 'txt.corp.test.', 'type' => 'TXT', 'content' => 'say "hi" '.str_repeat('x', 300), 'ttl' => 300, 'priority' => null],
            ...$extra,
        ],
    ]);
}

/**
 * What BIND would answer to an AXFR of the zone (net_dns2 RRs, as parsed from the wire).
 *
 * @return list<RR>
 */
function bindAxfr(string $soa, array $lines): array
{
    $rrs = array_map(fn (string $l): RR => RR::fromString($l), ["corp.test. 300 IN SOA {$soa}", ...$lines]);

    return [...$rrs, $rrs[0]];
}

const BIND_CURRENT = [
    'corp.test. 300 IN NS ns1.corp.test.',
    'ns1.corp.test. 300 IN A 192.0.2.1',
    'www.corp.test. 60 IN A 192.0.2.10',
    'v6.corp.test. 60 IN AAAA 2001:db8:0:0:0:0:0:10',
    'corp.test. 300 IN MX 10 MAIL.corp.test.',
];

function bindTxt(): RR
{
    $txt = RR::fromString('txt.corp.test. 300 IN TXT "a"');
    $txt->text = [new Text('say "hi" '.substr(str_repeat('x', 300), 0, 246)), new Text(str_repeat('x', 54))];

    return $txt;
}

it('encodes RNDC requests byte for byte like rndc 9.20 (captured vector) and checks answer signatures', function () {
    $secret = (string) base64_decode('brFIdS5GzFdK/w7dOA5hlVt/h5g14iXyBulTCRUhSK8=');
    // `rndc status` first message (type null) captured from rndc 9.20.31 with this key.
    $captured = '000000d100000001055f61757468020000006304687368610100000059a372736866754545775050447945653448615064527330376f5550502b6c7a584b624e6839467a7538534d6b3d'
        .str_repeat('00', 44).'055f6374726c020000003b045f7365720100000009373138303034363531045f74696d010000000a31373935313632333338045f657870010000000a31373935313632333938'
        .'055f64617461020000000e047479706501000000046e756c6c';

    $message = Rndc::message(['_ser' => '718004651', '_tim' => '1795162338', '_exp' => '1795162398'], ['type' => 'null'], $secret);
    expect(bin2hex($message))->toBe($captured);

    $body = substr($message, 4);
    expect(Rndc::parse($body, $secret))->toBe(['_ctrl' => ['_ser' => '718004651', '_tim' => '1795162338', '_exp' => '1795162398'], '_data' => ['type' => 'null']])
        ->and(fn () => Rndc::parse(substr($body, 0, -1).'x', $secret))->toThrow(DriverException::class)
        ->and(fn () => Rndc::parse($body, 'other-key'))->toThrow(DriverException::class);
});

it('refuses RNDC answers that are not a fresh reply to our serial with the connection nonce', function () {
    $now = 1795162338;
    $reply = fn (array $ctrl = []): array => ['_ctrl' => [...['_ser' => '7', '_tim' => (string) $now, '_exp' => (string) ($now + 60), '_rpl' => '1', '_nonce' => '42'], ...$ctrl]];

    Rndc::verifyReply($reply(), '7', '42', $now);
    Rndc::verifyReply($reply(['_nonce' => '99']), '7', null, $now); // handshake: the nonce is being handed out

    foreach ([['_rpl' => '0'], ['_ser' => '8'], ['_nonce' => '43'], ['_tim' => (string) ($now - 3600)], ['_exp' => (string) ($now - 400)]] as $tampered) {
        expect(fn () => Rndc::verifyReply($reply($tampered), '7', '42', $now))->toThrow(DriverException::class);
    }
});

it('plans an empty UPDATE when BIND already matches (case, IPv6 form, IDN and TXT chunks ignored)', function () {
    $idn = ['name' => 'xn--tst-jma.corp.test.', 'type' => 'CNAME', 'content' => 'xn--tst-jma.example.', 'ttl' => 300, 'priority' => null];
    $axfr = [
        ...bindAxfr('ns1.corp.test. host\.master.corp.test. 2026112001 3600 600 1209600 300', [...BIND_CURRENT, 'xn--tst-jma.corp.test. 300 IN CNAME xn--tst-jma.example.']),
        bindTxt(),
    ];

    expect(ZoneDiff::plan(bindZone(extra: [$idn]), $axfr))->toBe(['ops' => [], 'changes' => 0]);
});

it('plans only the changed RRsets, keeping apex NS and SOA rules of RFC 2136', function () {
    $current = [...BIND_CURRENT, 'old.corp.test. 300 IN CNAME www.corp.test.', 'corp.test. 300 IN NS ns9.example.net.'];
    $axfr = [...bindAxfr('ns1.corp.test. host\.master.corp.test. 2026112001 3600 600 1209600 300', $current), bindTxt()];
    $zone = bindZone(2026112002, [['name' => 'www.corp.test.', 'type' => 'A', 'content' => '192.0.2.11', 'ttl' => 60, 'priority' => null]]);

    $plan = ZoneDiff::plan($zone, $axfr);

    expect($plan['changes'])->toBe(4)->and($plan['ops'])->toBe([
        ['soa', $zone],
        ['add', 'corp.test. 300 IN NS ns1.corp.test.'],
        ['delete', 'corp.test. 0 IN NS ns9.example.net.'],
        ['delete_rrset', 'www.corp.test.', 'A'],
        ['add', 'www.corp.test. 60 IN A 192.0.2.10'],
        ['add', 'www.corp.test. 60 IN A 192.0.2.11'],
        ['delete_rrset', 'old.corp.test.', 'CNAME'],
    ]);
});

it('hand-encodes the UPDATE SOA so a dotted RNAME local part stays one label', function () {
    $soa = SoaUpdate::make('corp.test.', 300, bindZone()->soa);

    expect(bin2hex($soa->wire()))->toBe(bin2hex("\x03ns1\x04corp\x04test\0"."\x0bhost.master\x04corp\x04test\0".pack('N5', 2026112001, 3600, 600, 1209600, 300)))
        ->and($soa->type->label())->toBe('SOA');
});

it('renders a complete zone file for new dynamic zones', function () {
    expect(ZoneDiff::zoneFile(bindZone()))->toContain("\$TTL 300\n")
        ->toContain('corp.test. 300 IN SOA ns1.corp.test. host\.master.corp.test. 2026112001 3600 600 1209600 300')
        ->toContain('corp.test. 300 IN MX 10 mail.corp.test.')
        ->toContain('txt.corp.test. 300 IN TXT "say \"hi\" xxx');
});

it('maps an AXFR to an imported zone with warnings for unsupported types', function () {
    $axfr = bindAxfr('ns.legacy.test. john\.doe.legacy.test. 7 7200 900 604800 60', ['corp.test. 300 IN MX 20 MX.corp.test.', 'corp.test. 300 IN HINFO "PC" "Linux"']);

    $zone = ZoneDiff::toImported('corp.test', $axfr, secondary: true);

    expect($zone->name)->toBe('corp.test.')->and($zone->serial)->toBe(7)
        ->and($zone->soa)->toMatchArray(['primary_ns' => 'ns.legacy.test.', 'admin_email' => 'john.doe@legacy.test', 'minimum' => 60])
        ->and($zone->records)->toBe([['name' => 'corp.test.', 'type' => 'MX', 'content' => 'mx.corp.test.', 'priority' => 20, 'ttl' => 300]])
        ->and($zone->warnings)->toHaveCount(2); // secondary zone + HINFO
});

it('edits only its own line of the managed include and refuses values that could inject configuration', function () {
    $block = ZonesConf::block('Corp.Test.', '/var/lib/bind/corp.test.db', 'magicdns');
    expect($block)->toBe('zone "corp.test" { type primary; file "/var/lib/bind/corp.test.db"; check-integrity no; allow-update { key "magicdns"; }; allow-transfer { key "magicdns"; }; };');

    $conf = ZonesConf::put("// admin note\nzone \"other.test\" { type primary; file \"x\"; };\n", 'corp.test.', $block);
    $secondary = ZonesConf::block('corp.test', '/var/lib/bind/corp.test.db', 'magicdns', ['primaries' => '192.0.2.53', 'port' => 5353]);

    expect(ZonesConf::has($conf, 'corp.test'))->toBeTrue()
        ->and(ZonesConf::put($conf, 'corp.test', $block))->toBe($conf)
        ->and(ZonesConf::put($conf, 'corp.test', $secondary))->toContain('primaries { 192.0.2.53 port 5353 key "magicdns"; };')->not->toContain('type primary; file "/var/lib/bind/corp')
        ->and(ZonesConf::remove($conf, 'corp.test.'))->toContain('// admin note')->toContain('other.test')->not->toContain('corp.test')
        ->and(fn () => ZonesConf::block('evil.test"; }; include "/etc/passwd', '/x', 'k'))->toThrow(DriverException::class)
        ->and(fn () => ZonesConf::block('ok.test', '/x"; };', 'k'))->toThrow(DriverException::class);
});

it('accepts the pinned SSH host key as a key line or a SHA256 fingerprint', function () {
    $server = 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIKPM0gt42yqvpsZax1SE0KpMogKSDtIPK8NWr5Wuq3VG';
    $fingerprint = 'SHA256:'.rtrim(base64_encode(hash('sha256', (string) base64_decode('AAAAC3NzaC1lZDI1NTE5AAAAIKPM0gt42yqvpsZax1SE0KpMogKSDtIPK8NWr5Wuq3VG'), true)), '=');

    expect(BindSsh::hostKeyMatches($server, $server.' bind9-dev-host'))->toBeTrue()
        ->and(BindSsh::hostKeyMatches($server, '[bind.test]:22 '.$server))->toBeTrue()
        ->and(BindSsh::hostKeyMatches($server, $fingerprint))->toBeTrue()
        ->and(BindSsh::hostKeyMatches($server, 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAWbqfAbVUSKiaHotbGZT1L6AifA2xAAC9weqeT2LbqP'))->toBeFalse()
        ->and(BindSsh::hostKeyMatches($server, ''))->toBeFalse();
});

it('reads version, uptime and QPS (counter delta between polls) from the statistics channel', function () {
    Http::fake(['http://bind.test:8053/json/v1/server' => Http::sequence()
        ->push(['version' => '9.20.31', 'boot-time' => '2026-11-20T08:00:00.000Z', 'current-time' => '2026-11-20T09:00:00.000Z', 'opcodes' => ['QUERY' => 1000, 'UPDATE' => 3]])
        ->push(['version' => '9.20.31', 'boot-time' => '2026-11-20T08:00:00.000Z', 'current-time' => '2026-11-20T09:00:30.000Z', 'opcodes' => ['QUERY' => 1600, 'UPDATE' => 3]]),
        'http://bind.test:8053/json/v1/zones' => Http::response(['views' => [
            '_default' => ['zones' => [['name' => 'corp.test', 'class' => 'IN', 'serial' => 5, 'type' => 'primary'], ['name' => 'rpz', 'class' => 'IN', 'type' => 'redirect']]],
            '_bind' => ['zones' => [['name' => 'version.bind', 'class' => 'CH', 'type' => 'builtin']]],
        ]]),
    ]);
    $driver = app()->make(Bind9Driver::class, ['connection' => new DriverConnection('bind9', 'n1', 'http://bind.test:8053', ['rndc_secret' => 'eA=='])]);

    $first = $driver->getHealthMetrics();
    $second = $driver->getHealthMetrics();

    expect($first)->version->toBe('9.20.31')->uptime_s->toBe(3600)->qps->toBeNull()
        ->and($first->details)->toBe(['queries' => 1000, 'updates' => 3, 'zones' => 1])
        ->and($second->qps)->toBe(20.0);
});

it('secondary mode grants the transfer through the Zones contract before touching BIND', function () {
    $grants = new class implements ZoneTransferPeers
    {
        /** @var list<list<string>> */
        public array $calls = [];

        public function grant(string $zoneName, string $peer, string $tsigName, string $tsigAlgorithm, string $tsigSecret): bool
        {
            $this->calls[] = [$zoneName, $peer, $tsigName, $tsigAlgorithm, $tsigSecret];

            return true;
        }

        public function revoke(string $zoneName, string $peer): bool
        {
            return false;
        }
    };
    app()->instance(ZoneTransferPeers::class, $grants);
    Http::fake(['http://192.0.2.10:8053/json/v1/zones' => Http::response(['views' => ['_default' => ['zones' => []]]])]);
    $connection = new DriverConnection('bind9', 'n1', 'http://192.0.2.10:8053', [
        'bind_mode' => 'secondary', 'source_node' => '192.0.2.53', 'bind_address' => '198.51.100.7', 'tsig_name' => 'bind-node.', 'tsig_secret' => 'c2VjcmV0',
    ]);

    // No SSH credentials: the grant happens, then creating the secondary zone stops with a clear error.
    expect(fn () => app()->make(Bind9Driver::class, ['connection' => $connection])->pushZone(bindZone()))
        ->toThrow(DriverException::class, __('SSH access to the BIND server is not configured (user, private key and host key).'));
    expect($grants->calls)->toBe([['corp.test.', '198.51.100.7', 'bind-node', 'hmac-sha256', 'c2VjcmV0']]);

    $missing = new DriverConnection('bind9', 'n1', 'http://192.0.2.10:8053', ['bind_mode' => 'secondary']);
    expect(fn () => app()->make(Bind9Driver::class, ['connection' => $missing])->pushZone(bindZone()))->toThrow(DriverException::class, __('Secondary mode needs the address of the source magic-dnsd node (IP or IP:port).'));
});

it('reports a statistics channel failure without throwing', function () {
    Http::fake(['http://bind.test:8053/json/v1/server' => Http::response('nope', 503)]);

    $test = app()->make(Bind9Driver::class, ['connection' => new DriverConnection('bind9', 'n1', 'http://bind.test:8053', ['rndc_secret' => 'eA=='])])->testConnection();

    expect($test->ok)->toBeFalse()->and($test->message)->toContain('503');
});
