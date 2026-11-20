<?php

declare(strict_types=1);

namespace Modules\Telemetry\Enums;

enum Severity: string
{
    case Info = 'info';
    case Warn = 'warn';
    case Crit = 'crit';

    public function rank(): int
    {
        return match ($this) {
            self::Info => 0,
            self::Warn => 1,
            self::Crit => 2,
        };
    }

    public function next(): ?self
    {
        return match ($this) {
            self::Info => self::Warn,
            self::Warn => self::Crit,
            self::Crit => null,
        };
    }

    public function atLeast(self $minimum): bool
    {
        return $this->rank() >= $minimum->rank();
    }
}
