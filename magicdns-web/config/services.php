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
