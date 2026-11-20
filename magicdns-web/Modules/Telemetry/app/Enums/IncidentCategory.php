<?php

declare(strict_types=1);

namespace Modules\Telemetry\Enums;

/**
 * Detectors of docs/11 §5 (one alert_rules row each).
 */
enum IncidentCategory: string
{
    case HeartbeatLost = 'heartbeat_lost';
    case SyncFailed = 'sync_failed';
    case AnomalyNxdomain = 'anomaly_nxdomain';
    case AnomalyTunneling = 'anomaly_tunneling';
    case AnomalyBurst = 'anomaly_burst';
    case BlocklistFailed = 'blocklist_failed';
    /** docs/13 §2: zone push to an external node failed after its retries. */
    case DriverSync = 'driver_sync';

    /** Anomalies resolve after a quiet period; the others as soon as the condition clears. */
    public function isAnomaly(): bool
    {
        return str_starts_with($this->value, 'anomaly_');
    }
}
