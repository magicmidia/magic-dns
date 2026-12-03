<?php

return [

    /*
    |--------------------------------------------------------------------------
    | Third Party Services
    |--------------------------------------------------------------------------
    |
    | This file is for storing the credentials for third party services such
    | as Mailgun, Postmark, AWS and more. This file provides the de facto
    | location for this type of information, allowing packages to have
    | a conventional file to locate the various service credentials.
    |
    */

    // HMAC secret shared with magic-dns-gateway for /internal/v1 (docs/07 §1); at least 32 bytes.
    'magicdns_internal' => [
        'secret' => env('MAGICDNS_INTERNAL_SECRET'),
    ],

    // KEK for DNSSEC/TSIG/TLS private material (docs/12 §1): 32 bytes base64, same value as MAGICDNS_GATEWAY_SECRETS_KEY.
    'magicdns_secrets' => [
        'key' => env('MAGICDNS_SECRETS_KEY'),
    ],

    // Only checked for reachability by the setup wizard (docs/16 C20); nodes and gateway have their own settings.
    'nats' => [
        'url' => env('NATS_URL', 'nats://127.0.0.1:4222'),
    ],

    // Opt-in anonymous telemetry (docs/16 §8.1, 8-13): nothing is sent while this is empty.
    'magicdns_telemetry' => [
        'url' => env('MAGICDNS_TELEMETRY_URL'),
    ],

    // "Check for updates": JSON {"version", "url"} read daily when enabled; empty = the option is hidden, nothing is sent.
    'magicdns_updates' => [
        'url' => env('MAGICDNS_UPDATE_URL'),
    ],

    // "Report a problem" opens a pre-filled issue here in the browser (docs/16 §8.1, 8-12), e.g. …/issues/new.
    'magicdns_issue_tracker' => [
        'url' => env('MAGICDNS_ISSUE_TRACKER_URL'),
    ],

    // DB-IP Lite country database (MMDB, CC-BY 4.0) downloaded monthly by magicdns:geoip:update (docs/16 C22).
    'magicdns_geoip' => [
        'url' => env('MAGICDNS_GEOIP_URL', 'https://download.db-ip.com/free/dbip-country-lite-{year}-{month}.mmdb.gz'),
    ],

    // SAML 2.0 (docs/16 C21): filled at runtime from SsoSettings by SsoController.
    'saml2' => [],

    'postmark' => [
        'key' => env('POSTMARK_API_KEY'),
    ],

    'resend' => [
        'key' => env('RESEND_API_KEY'),
    ],

    'ses' => [
        'key' => env('AWS_ACCESS_KEY_ID'),
        'secret' => env('AWS_SECRET_ACCESS_KEY'),
        'region' => env('AWS_DEFAULT_REGION', 'us-east-1'),
    ],

    'slack' => [
        'notifications' => [
            'bot_user_oauth_token' => env('SLACK_BOT_USER_OAUTH_TOKEN'),
            'channel' => env('SLACK_BOT_USER_DEFAULT_CHANNEL'),
        ],
    ],

];
