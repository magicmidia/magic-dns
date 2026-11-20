<?php

declare(strict_types=1);

namespace Modules\Filtering\Support;

use Modules\Filtering\Enums\BlocklistFormat;

/**
 * Converts a downloaded list into the normalized text of docs/10 §2: one entry per line (`d` blocks,
 * `@@d` excepts, both with subdomains), unique, byte-sorted, `\n`-terminated. Pure: no I/O.
 */
final class BlocklistNormalizer
{
    /**
     * Names some hosts files map to loopback/multicast for the OS itself, never meant to be blocked.
     */
    private const HOSTS_IGNORED = [
        'localhost', 'localhost.localdomain', 'local', 'broadcasthost', 'ip6-localhost', 'ip6-loopback',
        'ip6-localnet', 'ip6-mcastprefix', 'ip6-allnodes', 'ip6-allrouters', 'ip6-allhosts',
    ];

    /**
     * @param  iterable<string>  $lines
     * @return array{content: string, count: int}
     */
    public function normalize(BlocklistFormat $format, iterable $lines): array
    {
        $entries = [];
        $origin = null;
        $parenDepth = 0;

        foreach ($lines as $line) {
            $found = match ($format) {
                BlocklistFormat::Hosts => $this->hostsLine($line),
                BlocklistFormat::Domains => $this->domainsLine($line),
                BlocklistFormat::Adblock => $this->adblockLine($line),
                BlocklistFormat::Rpz => $this->rpzLine($line, $origin, $parenDepth),
            };

            foreach ($found as $entry) {
                $entries[$entry] = true;
            }
        }

        $entries = array_map(strval(...), array_keys($entries));
        sort($entries, SORT_STRING);

        return ['content' => $entries === [] ? '' : implode("\n", $entries)."\n", 'count' => count($entries)];
    }

    /**
     * `0.0.0.0 a.com b.com # comment`: every name after an IP address.
     *
     * @return list<string>
     */
    private function hostsLine(string $line): array
    {
        $tokens = preg_split('/\s+/', trim(explode('#', $line, 2)[0]), -1, PREG_SPLIT_NO_EMPTY) ?: [];

        if (count($tokens) < 2 || filter_var($tokens[0], FILTER_VALIDATE_IP) === false) {
            return [];
        }

        $entries = [];
        foreach (array_slice($tokens, 1) as $name) {
            $domain = FilterDomain::normalize($name);
            if ($domain !== null && ! in_array($domain, self::HOSTS_IGNORED, true)) {
                $entries[] = $domain;
            }
        }

        return $entries;
    }

    /**
     * One domain per line; `*.d` → `d`; `#` and `!` comments.
     *
     * @return list<string>
     */
    private function domainsLine(string $line): array
    {
        $line = trim($line);
        if ($line === '' || $line[0] === '!' || $line[0] === '#') {
            return [];
        }

        $name = preg_split('/\s+/', trim(explode('#', $line, 2)[0]))[0] ?? '';
        $domain = FilterDomain::normalize(str_starts_with($name, '*.') ? substr($name, 2) : $name);

        return $domain === null ? [] : [$domain];
    }

    /**
     * Only `||d^` and `@@||d^` (optionally `$important`); cosmetic, path and other-modifier rules are skipped.
     *
     * @return list<string>
     */
    private function adblockLine(string $line): array
    {
        if (preg_match('/^(@@)?\|\|([^\^\/$|*]+)\^(?:\$(important))?$/i', trim($line), $m) !== 1) {
            return [];
        }

        $domain = FilterDomain::normalize($m[2]);

        return $domain === null ? [] : [$m[1].$domain];
    }

    /**
     * RPZ zone lines: `d CNAME .` / `*.d CNAME .` → `d`; `CNAME rpz-passthru.` → `@@d`; any other action → `d`.
     * SOA/NS, directives, `rpz-*` triggers (IP, NSDNAME…) and multi-line SOA bodies are skipped.
     *
     * @return list<string>
     */
    private function rpzLine(string $line, ?string &$origin, int &$parenDepth): array
    {
        $line = trim(explode(';', $line, 2)[0]);
        $opened = $parenDepth > 0;
        $parenDepth = max(0, $parenDepth + substr_count($line, '(') - substr_count($line, ')'));

        if ($line === '' || $opened) {
            return [];
        }

        $tokens = preg_split('/\s+/', $line, -1, PREG_SPLIT_NO_EMPTY) ?: [];

        if (strtoupper($tokens[0]) === '$ORIGIN' && isset($tokens[1])) {
            $origin = rtrim(strtolower($tokens[1]), '.');

            return [];
        }

        if ($tokens[0][0] === '$' || $tokens[0] === '@' || count($tokens) < 3) {
            return [];
        }

        // owner [ttl] [class] type rdata
        $rest = array_slice($tokens, 1);
        while ($rest !== [] && (ctype_digit($rest[0]) || in_array(strtoupper($rest[0]), ['IN', 'CH', 'HS'], true))) {
            array_shift($rest);
        }
        $type = strtoupper($rest[0] ?? '');
        if ($type === '' || $type === 'SOA' || $type === 'NS') {
            return [];
        }

        $owner = strtolower($tokens[0]);
        if (str_ends_with($owner, '.') && $origin !== null && str_ends_with($owner, '.'.$origin.'.')) {
            $owner = substr($owner, 0, -strlen($origin) - 2);
        }
        if (str_starts_with($owner, '*.')) {
            $owner = substr($owner, 2);
        }
        if (preg_match('/(^|\.)rpz-[a-z-]+\.?$/', $owner) === 1) {
            return [];
        }

        $domain = FilterDomain::normalize($owner);
        if ($domain === null) {
            return [];
        }

        $passthru = $type === 'CNAME' && strtolower($rest[1] ?? '') === 'rpz-passthru.';

        return [($passthru ? '@@' : '').$domain];
    }
}
