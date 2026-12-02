<?php

return [
    'name' => 'Nodes',

    // Node bootstrap (docs/16 C19): script served at /install/node.sh and the gateway host:port of the wizard command.
    'install_script' => env('MAGICDNS_INSTALL_SCRIPT', base_path('../magicdns-core/scripts/install-node.sh')),
    'gateway_address' => env('MAGICDNS_GATEWAY_ADDRESS'),

    // ACME (RFC 8555) for TLS certificates distributed to the nodes (docs/12 §5).
    'acme' => [
        'directory_url' => env('ACME_DIRECTORY_URL') ?: (env('APP_ENV') === 'production'
            ? 'https://acme-v02.api.letsencrypt.org/directory'
            : 'https://acme-staging-v02.api.letsencrypt.org/directory'),
        'contact_email' => env('ACME_CONTACT_EMAIL'),
        // DNS-01: wait for every node to report the challenge serial, at most this long, before answering the CA.
        'propagation_timeout' => (int) env('ACME_PROPAGATION_TIMEOUT', 180),
        'poll_interval' => (int) env('ACME_POLL_INTERVAL', 5),
        // Order/authorization polling attempts (× poll_interval).
        'poll_attempts' => (int) env('ACME_POLL_ATTEMPTS', 24),
        'renew_days' => 30,
    ],
];
