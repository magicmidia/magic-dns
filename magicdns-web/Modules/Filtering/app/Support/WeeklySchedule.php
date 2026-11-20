<?php

declare(strict_types=1);

namespace Modules\Filtering\Support;

use Carbon\CarbonImmutable;
use Carbon\CarbonInterface;

/**
 * Policy schedule in local terms `{timezone, days: {mon: [["08:00","18:00"]], …}}` → UTC week minutes `[start, end)`
 * (0 = Monday 00:00 UTC, 10080 = end of week; docs/10 §3).
 */
final class WeeklySchedule
{
    public const DAYS = ['mon', 'tue', 'wed', 'thu', 'fri', 'sat', 'sun'];

    private const WEEK = 10080;

    /**
     * Offsets come from the week containing $reference (DST): the bundle is recompiled hourly to follow changes.
     *
     * @param  array{timezone: string, days: array<string, list<array{0: string, 1: string}>>}  $schedule
     * @return list<array{0: int, 1: int}>
     */
    public static function toUtcWindows(array $schedule, ?CarbonInterface $reference = null): array
    {
        $monday = CarbonImmutable::instance($reference ?? now())->setTimezone($schedule['timezone'])->startOfWeek(CarbonInterface::MONDAY);
        $windows = [];

        foreach (self::DAYS as $i => $day) {
            foreach ($schedule['days'][$day] ?? [] as [$from, $to]) {
                $start = self::at($monday, $i, $from);
                $minutes = (int) round($start->diffInMinutes(self::at($monday, $i, $to), true));
                if ($minutes <= 0) {
                    continue;
                }

                $utc = $start->utc();
                $begin = ($utc->dayOfWeekIso - 1) * 1440 + $utc->hour * 60 + $utc->minute;
                $end = $begin + $minutes;

                if ($end > self::WEEK) {
                    $windows[] = [$begin, self::WEEK];
                    $windows[] = [0, $end - self::WEEK];
                } else {
                    $windows[] = [$begin, $end];
                }
            }
        }

        return self::merge($windows);
    }

    /**
     * Minute of the UTC week for an instant.
     */
    public static function weekMinute(CarbonInterface $at): int
    {
        $utc = CarbonImmutable::instance($at)->utc();

        return ($utc->dayOfWeekIso - 1) * 1440 + $utc->hour * 60 + $utc->minute;
    }

    private static function at(CarbonImmutable $monday, int $day, string $time): CarbonImmutable
    {
        // "24:00" closes the day.
        return $time === '24:00' ? $monday->addDays($day + 1) : $monday->addDays($day)->setTimeFromTimeString($time);
    }

    /**
     * @param  list<array{0: int, 1: int}>  $windows
     * @return list<array{0: int, 1: int}>
     */
    private static function merge(array $windows): array
    {
        usort($windows, fn (array $a, array $b): int => $a <=> $b);
        $merged = [];

        foreach ($windows as $window) {
            $last = count($merged) - 1;
            if ($last >= 0 && $window[0] <= $merged[$last][1]) {
                $merged[$last][1] = max($merged[$last][1], $window[1]);
            } else {
                $merged[] = $window;
            }
        }

        return $merged;
    }
}
