<?php

declare(strict_types=1);

use Modules\Drivers\Data\ZoneDTO;
use Modules\Drivers\Engines\Unbound\UnboundControl;
use Modules\Drivers\Engines\Unbound\UnboundDriver;
use Modules\Drivers\Support\DriverConnection;
use Modules\Drivers\Support\DriverException;

/**
 * unbound-control fake: canned answers by command, every command recorded.
 */
function fakeUnbound(array $answers): object
{
    return new class($answers) implements UnboundControl
    {
        /** @var list<string> */
        public array $sent = [];

        public function __construct(private array $answers) {}

        public function run(DriverConnection $connection, string $command): string
        {
            $this->sent[] = $command;

            return $this->answers[$command] ?? "ok\n";
        }
    };
}

function unboundDriver(object $control): UnboundDriver
{
    return new UnboundDriver(new DriverConnection('unbound', 'n1', '192.0.2.10:8953'), $control);
}

it('converges the local data of a zone, rewriting only names that changed', function () {
    $control = fakeUnbound([
        'list_local_zones' => "zone.test. transparent\n",
        'list_local_data' => "keep.zone.test.\t300\tIN\tA\t192.0.2.1\nold.zone.test.\t300\tIN\tA\t192.0.2.9\nother.example.\t300\tIN\tA\t192.0.2.7\n",
    ]);

    $result = unboundDriver($control)->pushZone(ZoneDTO::fromSnapshot('zone.test.', 7, ['type' => 'native', 'records' => [
        ['name' => 'keep.zone.test.', 'type' => 'A', 'content' => '192.0.2.1', 'ttl' => 300],
        ['name' => 'www.zone.test.', 'type' => 'CNAME', 'content' => 'keep.zone.test.', 'ttl' => 60],
        ['name' => 'zone.test.', 'type' => 'MX', 'content' => 'mail.zone.test.', 'ttl' => 60, 'priority' => 10],
    ]]));

    expect($result->changes)->toBe(2)
        ->and($result->details['warnings'][0])->toContain('MX')
        ->and($control->sent)->not->toContain('local_data_remove keep.zone.test.')
        ->toContain('local_data_remove old.zone.test.')
        ->toContain('local_data www.zone.test. 60 IN CNAME keep.zone.test.')
        ->not->toContain('local_data_remove other.example.')
        ->not->toContain('local_zone zone.test. transparent');
});

it('adds a transparent local zone when the apex has none', function () {
    $control = fakeUnbound(['list_local_zones' => '', 'list_local_data' => '']);

    unboundDriver($control)->pushZone(ZoneDTO::fromSnapshot('new.test.', 1, ['type' => 'native', 'records' => []]));

    expect($control->sent)->toContain('local_zone new.test. transparent');
});

it('replaces a forward zone of the other kind and leaves an identical one alone', function () {
    $control = fakeUnbound(['list_forwards' => "fwd.test. IN forward 192.0.2.1\n", 'list_stubs' => '']);
    $zone = ZoneDTO::fromSnapshot('fwd.test.', 1, ['type' => 'stub', 'forwarders' => ['192.0.2.1', '[2001:db8::2]:5300'], 'records' => []]);

    expect(unboundDriver($control)->pushForwardZone($zone)->changes)->toBe(1)
        ->and($control->sent)->toContain('forward_remove fwd.test.', 'stub_add fwd.test. 192.0.2.1 2001:db8::2@5300');

    $same = fakeUnbound(['list_forwards' => '', 'list_stubs' => "fwd.test. IN stub 192.0.2.1 2001:db8::2@5300\n"]);
    expect(unboundDriver($same)->pushForwardZone($zone)->changes)->toBe(0);
});

it('refuses encrypted or named destinations', function () {
    expect(fn () => UnboundDriver::servers(['tls://1.1.1.1']))->toThrow(DriverException::class, 'tls://1.1.1.1')
        ->and(fn () => UnboundDriver::servers(['dns.example']))->toThrow(DriverException::class);
});

it('reads version, uptime and query counters', function () {
    $control = fakeUnbound([
        'status' => "version: 1.22.0\nverbosity: 1\nuptime: 1234 seconds\nunbound (pid 1) is running...\n",
        'stats_noreset' => "total.num.queries=50\ntotal.num.cachehits=40\ntotal.num.cachemiss=10\n",
    ]);

    $health = unboundDriver($control)->getHealthMetrics();

    expect($health->version)->toBe('1.22.0')->and($health->uptime_s)->toBe(1234)->and($health->details['queries'])->toBe(50);
});
