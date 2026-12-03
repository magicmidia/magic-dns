<?php

declare(strict_types=1);

namespace Modules\Telemetry\Support;

use Carbon\CarbonImmutable;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\DB;
use Illuminate\Validation\ValidationException;
use Modules\Filtering\Support\FilterDomain;
use Modules\Filtering\Support\IpNetwork;

/**
 * Query log search filters (Tela 7, GET /api/v1/logs). Built only through fromArray(), which validates and normalizes.
 */
final readonly class QueryLogFilters
{
    public const array SOURCES = ['auth', 'cache', 'upstream', 'blocked', 'rewrite'];

    public const array PROTOCOLS = ['udp', 'tcp', 'dot', 'doh', 'doq'];

    /**
     * @param  string|null  $domain  exact FQDN with trailing dot, or `*.suffix.` (subdomains only)
     * @param  string|null  $client  normalized CIDR (a bare address is /32 or /128)
     */
    private function __construct(
        public ?string $domain = null,
        public ?string $client = null,
        public ?string $nodeId = null,
        public ?string $qtype = null,
        public ?string $rcode = null,
        public ?string $source = null,
        public ?string $protocol = null,
        public ?CarbonImmutable $from = null,
        public ?CarbonImmutable $to = null,
        /** @var list<string>|null cluster filter (docs/16 C14): null = every node the query allows */
        public ?array $nodeIds = null,
        /** Only queries a `log_only` blocklist matched (`flags` bit 1, docs/10 §1 item 6). */
        public bool $logOnly = false,
    ) {}

    /**
     * Same filters restricted to $nodeIds (the selected cluster's nodes); null keeps them unrestricted.
     *
     * @param  list<string>|null  $nodeIds
     */
    public function withNodeIds(?array $nodeIds): self
    {
        return new self($this->domain, $this->client, $this->nodeId, $this->qtype, $this->rcode, $this->source,
            $this->protocol, $this->from, $this->to, $nodeIds, $this->logOnly);
    }

    public static function none(): self
    {
        return new self;
    }

    public static function fromRequest(Request $request): self
    {
        return self::fromArray($request->only(['domain', 'client', 'node', 'qtype', 'rcode', 'source', 'protocol', 'from', 'to', 'log_only']));
    }

    /**
     * @param  array<string, mixed>  $input
     *
     * @throws ValidationException
     */
    public static function fromArray(array $input): self
    {
        $value = fn (string $key): string => is_scalar($input[$key] ?? null) ? trim((string) $input[$key]) : '';
        $errors = [];

        $domain = null;
        if (($raw = $value('domain')) !== '') {
            $wildcard = str_starts_with($raw, '*.');
            $name = FilterDomain::normalize($wildcard ? substr($raw, 2) : $raw);
            if ($name === null) {
                $errors['domain'] = __('Use a domain (exact) or *.domain (subdomains).');
            } else {
                $domain = ($wildcard ? '*.' : '').$name.'.';
            }
        }

        $client = null;
        if (($raw = $value('client')) !== '') {
            $client = IpNetwork::normalize($raw, 4) ?? IpNetwork::normalize($raw, 6);
            if ($client === null) {
                $errors['client'] = __('Use an IPv4/IPv6 address or CIDR.');
            }
        }

        $node = $value('node');
        if ($node !== '' && preg_match('/^[0-9a-z]{26}$/i', $node) !== 1) {
            // The CLI/TUI `--node` passes names. shortcut: reads Nodes' table directly (no Nodes read contract yet).
            $node = preg_match('/^[A-Za-z0-9.-]{1,255}$/', $node) === 1
                ? (string) DB::table('nodes')->where('name', $node)->value('id')
                : '';
            if ($node === '') {
                $errors['node'] = __('Invalid node.');
            }
        }

        $qtype = strtoupper($value('qtype'));
        if ($qtype !== '' && preg_match('/^[A-Z0-9]{1,16}$/', $qtype) !== 1) {
            $errors['qtype'] = __('Invalid record type.');
        }

        $rcode = strtoupper($value('rcode'));
        if ($rcode !== '' && preg_match('/^[A-Z0-9]{1,16}$/', $rcode) !== 1) {
            $errors['rcode'] = __('Invalid RCODE.');
        }

        $source = strtolower($value('source'));
        if ($source !== '' && ! in_array($source, self::SOURCES, true)) {
            $errors['source'] = __('Invalid source.');
        }

        $protocol = strtolower($value('protocol'));
        if ($protocol !== '' && ! in_array($protocol, self::PROTOCOLS, true)) {
            $errors['protocol'] = __('Invalid protocol.');
        }

        [$from, $to] = [self::time($value('from'), 'from', $errors), self::time($value('to'), 'to', $errors)];

        if ($errors !== []) {
            throw ValidationException::withMessages($errors);
        }

        return new self($domain, $client, $node === '' ? null : strtolower($node), $qtype ?: null, $rcode ?: null,
            $source ?: null, $protocol ?: null, $from, $to, logOnly: filter_var($value('log_only'), FILTER_VALIDATE_BOOL));
    }

    /**
     * Filters as query-string values (what the UI echoes back).
     *
     * @return array<string, string>
     */
    public function toArray(): array
    {
        return array_filter([
            'domain' => $this->domain === null ? null : rtrim($this->domain, '.'),
            'client' => $this->client === null ? null : preg_replace('#/(32|128)$#', '', $this->client),
            'node' => $this->nodeId,
            'qtype' => $this->qtype,
            'rcode' => $this->rcode,
            'source' => $this->source,
            'protocol' => $this->protocol,
            'from' => $this->from?->toIso8601ZuluString(),
            'to' => $this->to?->toIso8601ZuluString(),
            'log_only' => $this->logOnly ? '1' : null,
        ], fn (?string $v): bool => $v !== null);
    }

    /**
     * @param  array<string, array<array-key, mixed>|string>  $errors
     */
    private static function time(string $raw, string $field, array &$errors): ?CarbonImmutable
    {
        if ($raw === '') {
            return null;
        }

        try {
            return CarbonImmutable::parse($raw)->utc();
        } catch (\Throwable) {
            $errors[$field] = __('Invalid date/time.');

            return null;
        }
    }
}
