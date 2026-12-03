<?php

declare(strict_types=1);

namespace Modules\Core\Events;

use Illuminate\Foundation\Events\Dispatchable;

/**
 * A notification passed the event switch and the mute window (Notifier): other modules forward it (signed webhooks).
 */
final class NotificationRaisedEvent
{
    use Dispatchable;

    public function __construct(
        public readonly string $event,
        public readonly string $title,
        public readonly string $body,
        public readonly ?string $url,
        public readonly string $severity,
    ) {}
}
