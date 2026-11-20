<?php

declare(strict_types=1);

namespace Modules\Zones\Support;

use Illuminate\Validation\ValidationException;

/**
 * RFC 1035 §5 master-file reader (docs/14 §4): `$ORIGIN`, `$TTL`, `@`, relative names, omitted owner/TTL/class,
 * multi-line parentheses, `;` comments and quoted strings with escapes. `$INCLUDE` and `$GENERATE` are refused.
 * Output is raw (names absolute, content in docs/14 §3 presentation form); RfcRecordValidator checks it later.
 *
 * @phpstan-type Token array{text: string, quoted: bool}
 * @phpstan-type ParsedRecord array{name: string, type: string, content: string, ttl: int, priority: int|null, line: int}
 * @phpstan-type Warning array{line: int|null, message: string}
 */
final class BindZoneParser
{
    private const CLASSES = ['IN', 'CH', 'HS', 'CS'];

    private const MAX_TTL = 2147483647;

    /** Longest field (quotes excluded): record content is at most 4 096 characters anyway (RfcRecordValidator). */
    private const MAX_TOKEN = 4096;

    /**
     * @return array{name: string|null, soa: array<string, int|string>, records: list<ParsedRecord>, warnings: list<Warning>}
     *
     * @throws ValidationException refused directive, unbalanced quote/parenthesis, invalid $ORIGIN/$TTL
     */
    public static function parse(string $text, ?string $origin, int $defaultTtl): array
    {
        $origin = $origin === null ? null : DomainName::absolute($origin);
        $zoneName = null;
        $ttl = null;
        $lastTtl = null;
        $owner = null;
        $soa = [];
        $records = [];
        $warnings = [];

        foreach (self::entries($text) as [$line, $blankOwner, $tokens]) {
            $first = $tokens[0]['text'];

            if (! $tokens[0]['quoted'] && str_starts_with($first, '$')) {
                $directive = strtoupper($first);
                $argument = $tokens[1]['text'] ?? '';
                if ($directive === '$INCLUDE' || $directive === '$GENERATE') {
                    self::fail($line, __(':directive is not supported.', ['directive' => $directive]));
                } elseif ($directive === '$ORIGIN') {
                    $origin = self::qualify($argument, $origin) ?? self::fail($line, __('Invalid $ORIGIN.'));
                    $zoneName ??= $origin;
                } elseif ($directive === '$TTL') {
                    $ttl = self::ttl($argument) ?? self::fail($line, __('Invalid $TTL.'));
                } else {
                    $warnings[] = ['line' => $line, 'message' => __('Unknown directive :directive ignored.', ['directive' => $first])];
                }

                continue;
            }

            $i = 0;
            if (! $blankOwner) {
                $owner = self::qualify($first, $origin);
                $i = 1;
            }
            if ($owner === null) {
                $warnings[] = ['line' => $line, 'message' => __('Record without a valid owner name (relative name and no $ORIGIN?).')];

                continue;
            }

            // TTL and class are optional and may come in either order (RFC 1035 §5.1).
            $recordTtl = null;
            $class = 'IN';
            while (isset($tokens[$i]) && ! $tokens[$i]['quoted']) {
                $text = $tokens[$i]['text'];
                if ($recordTtl === null && ($value = self::ttl($text)) !== null) {
                    $recordTtl = $value;
                } elseif (in_array(strtoupper($text), self::CLASSES, true)) {
                    $class = strtoupper($text);
                } else {
                    break;
                }
                $i++;
            }

            $type = strtoupper($tokens[$i]['text'] ?? '');
            $rdata = array_slice($tokens, $i + 1);
            if ($type === '' || $rdata === []) {
                $warnings[] = ['line' => $line, 'message' => __('Incomplete record ignored.')];

                continue;
            }
            if ($class !== 'IN') {
                $warnings[] = ['line' => $line, 'message' => __('Class :class ignored (only IN).', ['class' => $class])];

                continue;
            }
            if ($recordTtl !== null) {
                $lastTtl = $recordTtl;
            }
            $recordTtl ??= $ttl ?? $lastTtl ?? $defaultTtl;

            if ($type === 'SOA') {
                $soa = self::soa($rdata, $origin) ?? [];
                if ($soa === []) {
                    $warnings[] = ['line' => $line, 'message' => __('Invalid SOA ignored.')];
                }
                $zoneName ??= $owner;

                continue;
            }

            [$priority, $content] = self::rdata($type, $rdata, $origin);
            $records[] = ['name' => $owner, 'type' => $type, 'content' => $content, 'ttl' => $recordTtl, 'priority' => $priority, 'line' => $line];
        }

        return ['name' => $zoneName ?? $origin, 'soa' => $soa, 'records' => $records, 'warnings' => $warnings];
    }

    /**
     * Logical entries: [first line number, owner omitted (line starts blank), tokens]. Parentheses join lines.
     *
     * @return list<array{int, bool, non-empty-list<Token>}>
     */
    private static function entries(string $text): array
    {
        // Lexemes: quoted string, comment, ( ) newline or a lone quote, blanks, word (backslash escapes kept), and any
        // other character (\f, \v, a trailing backslash) captured to be refused. Possessive runs keep the PCRE stack flat.
        $pattern = '/"(?:[^"\\\\]++|\\\\.)*+"|;[^\n]*+|[()\n"]|[ \t\r]++|(?:[^\s;()"\\\\]++|\\\\.)++|(.)/s';
        if (preg_match_all($pattern, $text, $matches, PREG_SET_ORDER) === false) {
            // A silently truncated match list would make the import delete everything after the cut.
            self::fail(1, __('The file could not be read (:error).', ['error' => preg_last_error_msg()]));
        }

        $entries = [];
        $tokens = [];
        $depth = 0;
        $line = 1;
        $entryLine = 1;
        $blankOwner = false;
        $lineBlank = false;
        $lineHasContent = false;

        foreach ($matches as $match) {
            $lexeme = $match[0];
            if (isset($match[1])) {
                self::fail($line, __('Unexpected character (code :code).', ['code' => (string) ord($lexeme)]));
            }
            if ($lexeme === "\n") {
                if ($depth === 0 && $tokens !== []) {
                    $entries[] = [$entryLine, $blankOwner, $tokens];
                    $tokens = [];
                }
                $line++;
                $lineBlank = false;
                $lineHasContent = false;

                continue;
            }
            if (ctype_space($lexeme)) {
                $lineBlank = $lineBlank || ! $lineHasContent;

                continue;
            }
            if ($lexeme[0] === ';') {
                continue;
            }

            if ($tokens === [] && $depth === 0) {
                $entryLine = $line;
                $blankOwner = $lineBlank && ! $lineHasContent;
            }
            $lineHasContent = true;

            if ($lexeme === '(') {
                $depth++;
            } elseif ($lexeme === ')') {
                if (--$depth < 0) {
                    self::fail($line, __('Unbalanced parentheses.'));
                }
            } elseif ($lexeme === '"') {
                self::fail($line, __('Unterminated quoted string.'));
            } elseif (strlen($lexeme) > self::MAX_TOKEN + ($lexeme[0] === '"' ? 2 : 0)) {
                self::fail($line, __('Field longer than :max characters.', ['max' => (string) self::MAX_TOKEN]));
            } else {
                $tokens[] = ['text' => $lexeme, 'quoted' => $lexeme[0] === '"'];
            }
            $line += substr_count($lexeme, "\n");
        }

        if ($depth !== 0) {
            self::fail($entryLine, __('Unbalanced parentheses.'));
        }
        if ($tokens !== []) {
            $entries[] = [$entryLine, $blankOwner, $tokens];
        }

        return $entries;
    }

    /**
     * "@" → origin, "name." stays, "name" → "name.<origin>"; null when relative without origin.
     */
    private static function qualify(string $name, ?string $origin): ?string
    {
        if ($name === '@') {
            return $origin;
        }
        if ($name === '.' || str_ends_with($name, '.')) {
            return $name;
        }

        return $origin === null ? null : $name.'.'.$origin;
    }

    /**
     * Seconds, or BIND units (`1h30m`, `2d`, `1w`).
     */
    private static function ttl(string $value): ?int
    {
        if (ctype_digit($value)) {
            $seconds = strlen($value) <= 10 ? (int) $value : PHP_INT_MAX;
        } elseif (preg_match('/^(\d+[smhdw])+$/i', $value)) {
            preg_match_all('/(\d+)([smhdw])/i', $value, $m, PREG_SET_ORDER);
            $unit = ['s' => 1, 'm' => 60, 'h' => 3600, 'd' => 86400, 'w' => 604800];
            $seconds = array_sum(array_map(fn (array $g): int => (int) $g[1] * $unit[strtolower($g[2])], $m));
        } else {
            return null;
        }

        return $seconds <= self::MAX_TTL ? $seconds : null;
    }

    /**
     * Text of a quoted string: `\DDD` → byte, `\X` → X.
     */
    private static function unquote(string $token): string
    {
        $inner = str_starts_with($token, '"') ? substr($token, 1, -1) : $token;

        return (string) preg_replace_callback('/\\\\(\d{3}|.)/s', fn (array $m): string => ctype_digit($m[1]) ? chr((int) $m[1] % 256) : $m[1], $inner);
    }

    /**
     * [priority (MX/SRV only), content in the docs/14 §3 format] with relative target names qualified.
     *
     * @param  list<Token>  $rdata
     * @return array{int|null, string}
     */
    private static function rdata(string $type, array $rdata, ?string $origin): array
    {
        $texts = array_column($rdata, 'text');
        $name = fn (?string $n): string => $n === null ? '' : (self::qualify($n, $origin) ?? $n);
        $priority = fn (string $v): int => ctype_digit($v) && strlen($v) <= 5 ? (int) $v : -1;

        return match ($type) {
            'MX' => [$priority($texts[0]), $name($texts[1] ?? null)],
            'SRV' => [$priority($texts[0]), implode(' ', [...array_slice($texts, 1, 2), $name($texts[3] ?? null)])],
            'CNAME', 'NS', 'PTR', 'ALIAS' => [null, $name($texts[0])],
            'NAPTR' => [null, implode(' ', [...array_slice($texts, 0, 5), $name($texts[5] ?? null)])],
            'SVCB', 'HTTPS' => [null, implode(' ', [$texts[0], $name($texts[1] ?? null), ...array_slice($texts, 2)])],
            'TXT', 'SPF' => [null, implode('', array_map(self::unquote(...), $texts))],
            default => [null, implode(' ', $texts)],
        };
    }

    /**
     * `mname rname serial refresh retry expire minimum`; rname's first unescaped dot becomes "@".
     *
     * @param  list<Token>  $rdata
     * @return array<string, int|string>|null
     */
    private static function soa(array $rdata, ?string $origin): ?array
    {
        $f = array_column($rdata, 'text');
        if (count($f) !== 7) {
            return null;
        }
        // The serial is ignored on import (ours always grows), so one above 2^31-1 must not void the timers.
        $timers = [ctype_digit($f[2]) && strlen($f[2]) <= 10 ? (int) $f[2] : null, ...array_map(self::ttl(...), array_slice($f, 3))];
        if (in_array(null, $timers, true)) {
            return null;
        }
        $rname = rtrim((string) self::qualify($f[1], $origin), '.');
        $email = str_replace('\\.', '.', (string) preg_replace('/(?<!\\\\)\./', '@', $rname, 1));

        return [
            'primary_ns' => (string) self::qualify($f[0], $origin),
            'admin_email' => $email,
            'serial' => (int) $timers[0],
            'refresh' => (int) $timers[1],
            'retry' => (int) $timers[2],
            'expire' => (int) $timers[3],
            'minimum' => (int) $timers[4],
        ];
    }

    private static function fail(int $line, string $message): never
    {
        throw ValidationException::withMessages(['content' => __('Line :line: :message', ['line' => (string) $line, 'message' => $message])]);
    }
}
