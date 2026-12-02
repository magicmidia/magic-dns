//! Daemon logs shipped to the Control Plane (`TelemetryService.PushNodeLogs`, docs/16 B12) and the
//! zone transfer register (`target = "xfr"`).
//! shortcut: no-ops until B12 adds the drop-oldest queue and the shipper; callers (A) can use them now.
#![allow(dead_code)] // called by workstreams A/B during Onda 12

/// One AXFR/IXFR/NOTIFY/UPDATE event. `kind`: `axfr` | `ixfr` | `notify` | `sync` | `nats`;
/// `status`: `ok` | `running` | `refused` | `failed` | `noop`.
pub fn xfr_event(
    _zone: &str,
    _kind: &str,
    _peer: &str,
    _from_serial: u32,
    _to_serial: u32,
    _duration_ms: u64,
    _status: &str,
) {
}

/// One daemon log line. `level`: `DEBUG` | `INFO` | `NOTICE` | `WARN` | `ERROR`; `target`: module
/// (`xfr`, `sync`, `resolver`…).
pub fn node_log(_level: &str, _target: &str, _message: &str) {}
