<?php

declare(strict_types=1);

use Modules\Filtering\Enums\BlocklistFormat;
use Modules\Filtering\Support\BlocklistNormalizer;

function normalized(BlocklistFormat $format, string $raw): array
{
    return (new BlocklistNormalizer)->normalize($format, explode("\n", $raw));
}

it('parses hosts files, skipping loopback names, IPs as names and comments', function () {
    $raw = <<<'TXT'
        # StevenBlack-like header
        127.0.0.1 localhost
        ::1 localhost ip6-localhost
        0.0.0.0 0.0.0.0
        0.0.0.0 Ads.Example.com. tracker.example.com # inline
        127.0.0.1 ads.example.com
        not-an-ip bad.example.com
        0.0.0.0 bad_label-.ok.example.com
        0.0.0.0 1.2.3.4
        TXT;

    expect(normalized(BlocklistFormat::Hosts, $raw))->toBe([
        'content' => "ads.example.com\nbad_label-.ok.example.com\ntracker.example.com\n",
        'count' => 3,
    ]);
});

it('parses domain lists with wildcards and both comment styles', function () {
    $raw = "! title\n# comment\n*.Wild.example\nplain.example # note\n\ninvalid..example\n".str_repeat('a', 64).".example\n";

    expect(normalized(BlocklistFormat::Domains, $raw))->toBe(['content' => "plain.example\nwild.example\n", 'count' => 2]);
});

it('keeps only domain rules from adblock syntax, with @@ exceptions', function () {
    $raw = <<<'TXT'
        [Adblock Plus 2.0]
        ! comment
        ||ads.example.com^
        ||imp.example.com^$important
        @@||cdn.example.com^
        ||third.example.com^$third-party
        ||path.example.com/banner^
        example.com##.ad
        ||*.glob.example^
        TXT;

    expect(normalized(BlocklistFormat::Adblock, $raw))->toBe([
        'content' => "@@cdn.example.com\nads.example.com\nimp.example.com\n",
        'count' => 3,
    ]);
});

it('maps RPZ actions and skips SOA, NS and non-name triggers', function () {
    $raw = <<<'TXT'
        $TTL 300
        $ORIGIN rpz.local.
        @ IN SOA ns.rpz.local. admin.rpz.local. (
            1 3600 600 86400 300 )
        @ IN NS ns.rpz.local.
        bad.example CNAME .
        *.bad.example CNAME .
        good.example 300 IN CNAME rpz-passthru.
        drop.example CNAME rpz-drop.
        abs.example.rpz.local. CNAME .
        local.example A 10.0.0.1
        32.1.2.0.192.rpz-ip CNAME .
        TXT;

    expect(normalized(BlocklistFormat::Rpz, $raw))->toBe([
        'content' => "@@good.example\nabs.example\nbad.example\ndrop.example\nlocal.example\n",
        'count' => 5,
    ]);
});

it('converts IDN to punycode and returns an empty text for an empty list', function () {
    expect(normalized(BlocklistFormat::Domains, "bücher.example\n")['content'])
        ->toBe(function_exists('idn_to_ascii') ? "xn--bcher-kva.example\n" : '')
        ->and(normalized(BlocklistFormat::Domains, "# nothing\n"))->toBe(['content' => '', 'count' => 0]);
});
