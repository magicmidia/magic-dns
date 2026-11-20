<?php

return [
    'name' => 'Telemetry',

    /*
     * Control Plane Prometheus endpoint (docs/11 §7): GET /metrics with `Authorization: Bearer <token>`.
     * No token configured → the endpoint answers 404.
     */
    'metrics_token' => env('TELEMETRY_METRICS_TOKEN'),

    /*
     * Live Tail (telemetry:live): rows read per second and broadcast at most once per second (docs/11 §4).
     */
    'live' => [
        'max_rows_per_second' => 200,
    ],

    'notifications' => [
        // Generic webhooks on internal addresses: opt in explicitly (SSRF guard otherwise).
        'allow_private_hosts' => (bool) env('TELEMETRY_ALLOW_PRIVATE_HOSTS', false),
        'timeout_seconds' => 10,
    ],
];
