<?php

declare(strict_types=1);

namespace Modules\Telemetry\Enums;

/**
 * Timeline entries of an incident (docs/11 §5). `action` = quick action run from the incident (isolate, resync).
 */
enum IncidentEventType: string
{
    case Opened = 'opened';
    case Escalated = 'escalated';
    case Notified = 'notified';
    case NotifyFailed = 'notify_failed';
    case Acked = 'acked';
    case Resolved = 'resolved';
    case AutoResolved = 'auto_resolved';
    case Comment = 'comment';
    case Action = 'action';
}
