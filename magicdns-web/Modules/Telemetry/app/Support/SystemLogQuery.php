<?php

declare(strict_types=1);

namespace Modules\Telemetry\Support;

use Carbon\CarbonImmutable;
use Carbon\CarbonInterface;
use Illuminate\Database\Query\Builder;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\DB;
use Illuminate\Validation\ValidationException;
use Modules\Core\Support\Dialect;
use Modules\Telemetry\Logging\SystemLogHandler;
use Pdo\Sqlite;

/**
 * Filters and pages of `system_logs` (docs/16 C24): period, sources (`app`, …, `gateway`, `node` = every node,
 * `node:<id>` = one node), levels, text or regex on the message, newest first with a (timestamp, tie offset) cursor.
 *
 * @phpstan-type SystemLogRow array{logged_at: string, source: string, node_id: string|null, level: string, target: string, message: string, fields: array<mixed>|null}
 */
final readonly class SystemLogQuery
{
    public const array FIXED_SOURCES = [...SystemLogHandler::SOURCES, 'gateway'];

    private const string ORDER = 'logged_at DESC, source, target, message';

    /**
     * @param  list<string>  $sources
     * @param  list<string>  $levels
     */
    private function __construct(
        public array $sources = [],
        public array $levels = [],
        public ?string $text = null,
        public bool $regex = false,
        public ?CarbonImmutable $from = null,
        public ?CarbonImmutable $to = null,
    ) {}

    /**
     * @throws ValidationException
     */
    public static function fromRequest(Request $request): self
    {
        $data = validator($request->query(), [
            'sources' => ['nullable', 'array', 'max:50'],
            'sources.*' => ['string', 'regex:/^(app|queue|scheduler|auth|web|gateway|node|node:[0-9A-Za-z]{26})$/'],
            'levels' => ['nullable', 'array'],
            'levels.*' => ['string', 'in:'.implode(',', SystemLogHandler::LEVELS)],
            'q' => ['nullable', 'string', 'max:200'],
            'regex' => ['nullable', 'boolean'],
            'from' => ['nullable', 'date'],
            'to' => ['nullable', 'date'],
        ])->validate();

        $text = isset($data['q']) && trim((string) $data['q']) !== '' ? (string) $data['q'] : null;
        $regex = (bool) ($data['regex'] ?? false);
        if ($regex && $text !== null && @preg_match('/'.str_replace('/', '\/', $text).'/u', '') === false) {
            throw ValidationException::withMessages(['q' => __('Invalid regular expression.')]);
        }

        return new self(
            array_values(array_map(strtolower(...), (array) ($data['sources'] ?? []))),
            array_values((array) ($data['levels'] ?? [])),
            $text,
            $regex,
            isset($data['from']) ? CarbonImmutable::parse((string) $data['from'])->utc() : null,
            isset($data['to']) ? CarbonImmutable::parse((string) $data['to'])->utc() : null,
        );
    }

    /**
     * @return array{rows: list<SystemLogRow>, next_cursor: string|null}
     *
     * @throws ValidationException
     */
    public function page(int $limit, ?string $cursor = null): array
    {
        [$at, $skip] = $cursor === null ? [null, 0] : self::decodeCursor($cursor);
        $query = $this->builder()->when($at !== null, fn (Builder $q) => $q->where('logged_at', '<=', self::ts(CarbonImmutable::parse((string) $at))));
        $rows = self::rows($query->orderByRaw(self::ORDER)->offset($skip)->limit($limit + 1)->get()->all());
        $more = count($rows) > $limit;
        $rows = array_slice($rows, 0, $limit);

        $next = null;
        if ($more && $rows !== []) {
            $last = $rows[array_key_last($rows)]['logged_at'];
            $same = count(array_filter($rows, fn (array $r): bool => $r['logged_at'] === $last));
            $next = rtrim(strtr(base64_encode($last.'|'.($last === $at ? $skip + $same : $same)), '+/', '-_'), '=');
        }

        return ['rows' => $rows, 'next_cursor' => $next];
    }

    /**
     * Rows newer than $since, oldest first (live view).
     *
     * @return list<SystemLogRow>
     */
    public function since(CarbonInterface $since, int $limit): array
    {
        return array_reverse(self::rows($this->builder()->where('logged_at', '>', self::ts($since))->orderByRaw(self::ORDER)->limit($limit)->get()->all()));
    }

    /**
     * Rows per level in the period (histogram of the page).
     *
     * @return array<string, int>
     */
    public function levelCounts(): array
    {
        $counts = $this->builder()->groupBy('level')->selectRaw('level, count(*) AS count')->pluck('count', 'level');

        return array_combine(SystemLogHandler::LEVELS, array_map(fn (string $l): int => (int) ($counts[$l] ?? 0), SystemLogHandler::LEVELS));
    }

    /**
     * Every matching row, oldest first, in chunks (export).
     *
     * @return \Generator<int, SystemLogRow>
     */
    public function cursor(int $max): \Generator
    {
        foreach ($this->builder()->orderBy('logged_at')->limit($max)->cursor() as $row) {
            yield self::rows([$row])[0];
        }
    }

    public function builder(): Builder
    {
        $query = DB::table('system_logs');
        if ($this->sources !== []) {
            $query->where(function (Builder $q): void {
                foreach ($this->sources as $source) {
                    match (true) {
                        str_starts_with($source, 'node:') => $q->orWhere(fn (Builder $w) => $w->where('source', 'node')->where('node_id', substr($source, 5))),
                        default => $q->orWhere('source', $source),
                    };
                }
            });
        }
        $query->when($this->levels !== [], fn (Builder $q) => $q->whereIn('level', $this->levels))
            ->when($this->from !== null, fn (Builder $q) => $q->where('logged_at', '>=', self::ts($this->from)))
            ->when($this->to !== null, fn (Builder $q) => $q->where('logged_at', '<=', self::ts($this->to)));

        if ($this->text !== null) {
            if (! $this->regex) {
                $query->whereRaw('LOWER(message) LIKE ?', ['%'.addcslashes(mb_strtolower($this->text), '\\%_').'%']);
            } else {
                match (Dialect::driver()) {
                    'pgsql' => $query->whereRaw('message ~* ?', [$this->text]),
                    'mysql' => $query->whereRaw('message REGEXP ?', [$this->text]),
                    default => self::sqliteRegexp($query, $this->text),
                };
            }
        }

        return $query;
    }

    /**
     * SQLite has no REGEXP function of its own: PCRE, case-insensitive like the other dialects.
     */
    private static function sqliteRegexp(Builder $query, string $pattern): void
    {
        $pdo = DB::connection()->getPdo();
        if ($pdo instanceof Sqlite) {
            $pdo->createFunction('regexp', fn (string $p, ?string $value): int => (int) (@preg_match('/'.str_replace('/', '\/', $p).'/iu', (string) $value) === 1), 2);
        }
        $query->whereRaw('message REGEXP ?', [$pattern]);
    }

    /**
     * @param  list<object>  $rows
     * @return list<SystemLogRow>
     */
    private static function rows(array $rows): array
    {
        return array_map(fn (object $r): array => [
            'logged_at' => CarbonImmutable::parse((string) $r->logged_at, 'UTC')->utc()->format('Y-m-d\TH:i:s.u\Z'),
            'source' => (string) $r->source,
            'node_id' => $r->node_id === null ? null : trim((string) $r->node_id),
            'level' => (string) $r->level,
            'target' => (string) $r->target,
            'message' => (string) $r->message,
            'fields' => is_string($r->fields) ? (json_decode($r->fields, true) ?: null) : null,
        ], $rows);
    }

    private static function ts(CarbonInterface $time): string
    {
        $time = CarbonImmutable::instance($time)->utc();

        return Dialect::isPgsql() ? $time->format('Y-m-d\TH:i:s.u\Z') : $time->format('Y-m-d H:i:s.u');
    }

    /**
     * @return array{0: string, 1: int}
     *
     * @throws ValidationException
     */
    private static function decodeCursor(string $cursor): array
    {
        $parts = explode('|', (string) base64_decode(strtr($cursor, '-_', '+/'), true));
        if (count($parts) !== 2 || ! ctype_digit($parts[1]) || (int) $parts[1] > 10_000 || preg_match('/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{6}Z$/', $parts[0]) !== 1) {
            throw ValidationException::withMessages(['cursor' => __('Invalid cursor.')]);
        }

        return [$parts[0], (int) $parts[1]];
    }
}
