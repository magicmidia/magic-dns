<?php

$googleDomains = ['google.com', 'google.com.br', 'google.pt', 'google.co.uk', 'google.de', 'google.fr', 'google.es',
    'google.it', 'google.nl', 'google.ca', 'google.com.au', 'google.co.in', 'google.co.jp', 'google.com.mx',
    'google.com.ar', 'google.cl', 'google.com.co', 'google.com.pe'];

return [
    'name' => 'Filtering',

    /*
     * Block answer when no policy matches (bundle `default_block_mode`, docs/10 §3).
     * zero_ip | nxdomain | refused (custom_ip needs per-policy addresses).
     */
    'default_block_mode' => 'zero_ip',

    /*
     * Blocklist download limits (FetchBlocklistJob).
     */
    'fetch' => [
        'timeout_seconds' => 120,
        'max_bytes' => 100 * 1024 * 1024,
        // On-premise mirrors on internal addresses: opt in explicitly (SSRF guard otherwise).
        'allow_private_hosts' => (bool) env('FILTERING_ALLOW_PRIVATE_HOSTS', false),
    ],

    /*
     * Curated catalog (docs/06, Onda 6): added in one click, disabled until the user enables it.
     */
    'catalog' => [
        'hagezi_multi' => ['name' => 'HaGeZi Multi Normal', 'format' => 'adblock', 'source_url' => 'https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/multi.txt'],
        'hagezi_pro' => ['name' => 'HaGeZi Multi Pro', 'format' => 'adblock', 'source_url' => 'https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/pro.txt'],
        'hagezi_tif' => ['name' => 'HaGeZi Threat Intelligence Feeds', 'format' => 'adblock', 'source_url' => 'https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/tif.txt'],
        'oisd_small' => ['name' => 'OISD Small', 'format' => 'adblock', 'source_url' => 'https://small.oisd.nl/'],
        'oisd_big' => ['name' => 'OISD Big', 'format' => 'adblock', 'source_url' => 'https://big.oisd.nl/'],
        'stevenblack' => ['name' => 'StevenBlack Unified hosts', 'format' => 'hosts', 'source_url' => 'https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts'],
        '1hosts_lite' => ['name' => '1Hosts Lite', 'format' => 'adblock', 'source_url' => 'https://raw.githubusercontent.com/badmojr/1Hosts/master/Lite/adblock.txt'],
    ],

    /*
     * Safe Search: exact names rewritten (CNAME) to the provider's enforced endpoint (docs/10 §3 `rewrites`).
     *
     * @var array<string, array{target: string, domains: list<string>}>
     */
    'safe_search' => [
        'google' => [
            'target' => 'forcesafesearch.google.com',
            'domains' => array_merge(...array_map(fn (string $d): array => [$d, 'www.'.$d], $googleDomains)),
        ],
        'bing' => ['target' => 'strict.bing.com', 'domains' => ['www.bing.com']],
        'youtube' => [
            'target' => 'restrict.youtube.com',
            'domains' => ['www.youtube.com', 'm.youtube.com', 'youtubei.googleapis.com', 'youtube.googleapis.com', 'www.youtube-nocookie.com'],
        ],
        'duckduckgo' => ['target' => 'safe.duckduckgo.com', 'domains' => ['duckduckgo.com', 'www.duckduckgo.com']],
    ],
];
