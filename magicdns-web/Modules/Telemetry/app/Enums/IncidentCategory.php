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
    // docs/16 C11: from node alerts (heartbeat) and from the expiry/config detectors.
    case UpstreamDown = 'upstream_down';
    case CacheExhausted = 'cache_exhausted';
    case TlsCertExpiring = 'tls_cert_expiring';
    case DnssecKeyExpiring = 'dnssec_key_expiring';
    case DnssecResignLate = 'dnssec_resign_late';
    case TsigRotationDue = 'tsig_rotation_due';
    case ConfigRejected = 'config_rejected';

    /**
     * Category of a NodeAlert kind (docs/16 §2.2); null = not turned into an incident (`gateway_unreachable` never
     * reaches the Control Plane: the heartbeat goes through the gateway, so heartbeat_lost covers it).
     */
    public static function fromNodeAlert(string $kind): ?self
    {
        return match ($kind) {
            'upstream_down' => self::UpstreamDown,
            'cache_exhausted' => self::CacheExhausted,
            'tls_cert_expiring' => self::TlsCertExpiring,
            'key_expiring' => self::DnssecKeyExpiring,
            'sync_lag' => self::SyncFailed,
            default => null,
        };
    }

    /** Anomalies resolve after a quiet period; the others as soon as the condition clears. */
    public function isAnomaly(): bool
    {
        return str_starts_with($this->value, 'anomaly_');
    }
}
