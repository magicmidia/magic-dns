<?php

declare(strict_types=1);

use Carbon\CarbonImmutable;
use Modules\Filtering\Support\IpNetwork;
use Modules\Filtering\Support\WeeklySchedule;

it('converts local windows to UTC week minutes, splitting at the week boundary', function () {
    // São Paulo is UTC-3 all year (no DST since 2019).
    $schedule = ['timezone' => 'America/Sao_Paulo', 'days' => [
        'mon' => [['08:00', '18:00']],
        'sun' => [['20:00', '24:00']], // Sun 23:00 UTC → Mon 03:00 UTC
    ]];

    expect(WeeklySchedule::toUtcWindows($schedule, CarbonImmutable::parse('2026-11-18 12:00', 'UTC')))
        ->toBe([[0, 180], [660, 1260], [10020, 10080]]);
});

it('merges overlapping windows and moves windows backwards for zones east of UTC', function () {
    // Tokyo is UTC+9: Monday 01:00–03:00 local = Sunday 16:00–18:00 UTC.
    $schedule = ['timezone' => 'Asia/Tokyo', 'days' => ['mon' => [['01:00', '03:00'], ['02:00', '04:00']]]];

    expect(WeeklySchedule::toUtcWindows($schedule, CarbonImmutable::parse('2026-11-18', 'UTC')))->toBe([[9600, 9780]]);
});

it('normalizes and matches CIDRs, treating IPv4-mapped IPv6 as IPv4', function () {
    expect(IpNetwork::normalize('192.168.10.77/24', 4))->toBe('192.168.10.0/24')
        ->and(IpNetwork::normalize('2001:DB8:10::1/48', 6))->toBe('2001:db8:10::/48')
        ->and(IpNetwork::normalize('10.0.0.1', 4))->toBe('10.0.0.1/32')
        ->and(IpNetwork::normalize('10.0.0.0/33', 4))->toBeNull()
        ->and(IpNetwork::normalize('2001:db8::/48', 4))->toBeNull()
        ->and(IpNetwork::contains('192.168.10.0/24', '::ffff:192.168.10.5'))->toBeTrue()
        ->and(IpNetwork::contains('192.168.10.0/24', '192.168.11.5'))->toBeFalse()
        ->and(IpNetwork::contains('2001:db8:10::/48', '2001:db8:10:ff::1'))->toBeTrue()
        ->and(IpNetwork::contains('192.168.10.0/24', '2001:db8::1'))->toBeFalse();
});
