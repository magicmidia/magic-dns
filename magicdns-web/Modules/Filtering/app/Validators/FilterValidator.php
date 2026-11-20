<?php

declare(strict_types=1);

namespace Modules\Filtering\Validators;

use DateTimeZone;
use Illuminate\Validation\ValidationException;
use Modules\Filtering\Data\PolicyData;
use Modules\Filtering\Data\RuleData;
use Modules\Filtering\Enums\BlockMode;
use Modules\Filtering\Enums\RuleType;
use Modules\Filtering\Models\Blocklist;
use Modules\Filtering\Support\FilterDomain;
use Modules\Filtering\Support\IpNetwork;
use Modules\Filtering\Support\WeeklySchedule;

/**
 * Boundary checks + normalization for filtering inputs (Web and API share them through the actions).
 */
final class FilterValidator
{
    private const MAX_TARGETS = 512;

    private const MAX_WINDOWS_PER_DAY = 8;

    /**
     * Rust `regex` (used by the nodes) has no lookaround, backreferences, atomic groups, \K, recursion,
     * conditionals, comments, verbs, branch reset or possessive quantifiers, and only a fixed set of letter
     * escapes. Anything PCRE-only would pass here but be dropped by the nodes, so it is rejected.
     */
    private const UNSUPPORTED_REGEX = '/\(\?<?[=!]|\(\?>|\(\?\(|\(\?R|\(\?\d|\(\?#|\(\*|\(\?\||[*+?}]\+|\\\\[^dDsSwWbBAzpPxuUnrtfva\W]/';

    /**
     * Normalized policy attributes (everything but name/priority/enabled).
     *
     * @return array<string, mixed>
     *
     * @throws ValidationException
     */
    public function policy(PolicyData $data): array
    {
        $errors = [];
        $attributes = [
            'target_cidrs_v4' => $this->list($data->target_cidrs_v4 ?? [], fn (string $v): ?string => IpNetwork::normalize($v, 4), 'target_cidrs_v4', __('Invalid IPv4 CIDR: :value'), $errors),
            'target_cidrs_v6' => $this->list($data->target_cidrs_v6 ?? [], fn (string $v): ?string => IpNetwork::normalize($v, 6), 'target_cidrs_v6', __('Invalid IPv6 CIDR: :value'), $errors),
            'target_macs' => $this->list($data->target_macs ?? [], self::mac(...), 'target_macs', __('Invalid MAC address: :value'), $errors),
            'target_client_ids' => $this->list($data->target_client_ids ?? [], self::clientId(...), 'target_client_ids', __('Invalid Client ID: :value'), $errors),
            'block_mode' => $data->block_mode,
            'custom_block_ipv4' => null,
            'custom_block_ipv6' => null,
            'safe_search_enabled' => $data->safe_search_enabled,
            'blocked_services' => array_values(array_unique(array_map(strval(...), $data->blocked_services ?? []))),
            'blocklist_ids' => array_values(array_unique(array_map(fn ($id): string => strtolower((string) $id), $data->blocklist_ids ?? []))),
            'schedule' => null,
            'log_mode' => $data->log_mode,
        ];

        if ($data->block_mode === BlockMode::CustomIp) {
            $attributes['custom_block_ipv4'] = $this->ip($data->custom_block_ipv4, FILTER_FLAG_IPV4, 'custom_block_ipv4', $errors);
            $attributes['custom_block_ipv6'] = $this->ip($data->custom_block_ipv6, FILTER_FLAG_IPV6, 'custom_block_ipv6', $errors);
            if ($attributes['custom_block_ipv4'] === null && $attributes['custom_block_ipv6'] === null && ! isset($errors['custom_block_ipv4'])) {
                $errors['custom_block_ipv4'] = __('Custom IP mode needs an IPv4 and/or IPv6 address.');
            }
        }

        $unknownServices = array_diff($attributes['blocked_services'], array_keys((array) config('filtering.services')));
        if ($unknownServices !== []) {
            $errors['blocked_services'] = __('Unknown service: :value', ['value' => implode(', ', $unknownServices)]);
        }

        $missingLists = array_diff($attributes['blocklist_ids'], Blocklist::query()->whereIn('id', $attributes['blocklist_ids'])->pluck('id')->all());
        if ($missingLists !== []) {
            $errors['blocklist_ids'] = __('Unknown blocklist: :value', ['value' => implode(', ', $missingLists)]);
        }

        if ($data->schedule !== null) {
            $attributes['schedule'] = $this->schedule($data->schedule, $errors);
        }

        if ($errors !== []) {
            throw ValidationException::withMessages($errors);
        }

        return $attributes;
    }

    /**
     * Normalized pattern of a rule.
     *
     * @throws ValidationException
     */
    public function pattern(RuleData $data): string
    {
        $pattern = trim($data->pattern);

        $normalized = match ($data->match_type) {
            RuleType::Exact => FilterDomain::normalize($pattern),
            RuleType::Wildcard => str_starts_with($pattern, '*.')
                ? (($d = FilterDomain::normalize(substr($pattern, 2))) === null ? null : '*.'.$d)
                : FilterDomain::normalize($pattern),
            RuleType::Regex => $this->regex($pattern),
        };

        if ($normalized === null) {
            throw ValidationException::withMessages(['pattern' => match ($data->match_type) {
                RuleType::Regex => __('Invalid or unsupported regular expression (no lookaround or backreferences).'),
                RuleType::Wildcard => __('Use a domain (domain and subdomains) or *.domain (subdomains only).'),
                RuleType::Exact => __('Invalid domain name.'),
            }]);
        }

        return $normalized;
    }

    /**
     * http(s) URL, or null.
     */
    public function url(string $url): ?string
    {
        $url = trim($url);
        $scheme = strtolower((string) parse_url($url, PHP_URL_SCHEME));

        return filter_var($url, FILTER_VALIDATE_URL) !== false && in_array($scheme, ['http', 'https'], true)
            && parse_url($url, PHP_URL_HOST) ? $url : null;
    }

    /**
     * Delimited PCRE for a validated pattern (also used by the simulator).
     */
    public static function delimited(string $pattern): string
    {
        return '~'.str_replace('~', '\~', $pattern).'~';
    }

    private function regex(string $pattern): ?string
    {
        if ($pattern === '' || preg_match(self::UNSUPPORTED_REGEX, $pattern) === 1) {
            return null;
        }

        return @preg_match(self::delimited($pattern), '') === false ? null : $pattern;
    }

    /**
     * "AA-BB-CC-DD-EE-FF", "aabb.ccdd.eeff", "aabbccddeeff" → "aa:bb:cc:dd:ee:ff".
     */
    /**
     * DoH path segment / first SNI label (docs/12 §5): lowercase, `[a-z0-9-]{1,63}`.
     */
    public static function clientId(string $value): ?string
    {
        $value = strtolower(trim($value));

        return preg_match('/^[a-z0-9-]{1,63}$/', $value) === 1 ? $value : null;
    }

    public static function mac(string $value): ?string
    {
        $hex = strtolower((string) preg_replace('/[\s:.\-]/', '', $value));

        return preg_match('/^[0-9a-f]{12}$/', $hex) === 1 ? implode(':', str_split($hex, 2)) : null;
    }

    /**
     * @param  array<int, mixed>  $values
     * @param  callable(string): ?string  $normalize
     * @param  array<string, array<array-key, mixed>|string>  $errors
     * @return list<string>
     */
    private function list(array $values, callable $normalize, string $field, string $message, array &$errors): array
    {
        $out = [];
        foreach ($values as $value) {
            $value = trim((string) $value);
            if ($value === '') {
                continue;
            }
            $normalized = $normalize($value);
            if ($normalized === null) {
                $errors[$field] ??= str_replace(':value', $value, $message);

                continue;
            }
            $out[$normalized] = true;
        }

        if (count($out) > self::MAX_TARGETS) {
            $errors[$field] = __('At most :max entries.', ['max' => (string) self::MAX_TARGETS]);
        }

        return array_map(strval(...), array_keys($out));
    }

    /**
     * @param  array<string, array<array-key, mixed>|string>  $errors
     */
    private function ip(?string $value, int $flag, string $field, array &$errors): ?string
    {
        $value = trim((string) $value);
        if ($value === '') {
            return null;
        }
        if (filter_var($value, FILTER_VALIDATE_IP, $flag) === false) {
            $errors[$field] = $flag === FILTER_FLAG_IPV4 ? __('Invalid IPv4 address.') : __('Invalid IPv6 address.');

            return null;
        }

        return (string) inet_ntop((string) inet_pton($value));
    }

    /**
     * @param  array<array-key, mixed>  $schedule
     * @param  array<string, array<array-key, mixed>|string>  $errors
     * @return array{timezone: string, days: array<string, list<array{0: string, 1: string}>>}|null
     */
    private function schedule(array $schedule, array &$errors): ?array
    {
        $timezone = (string) ($schedule['timezone'] ?? '');
        if (! in_array($timezone, DateTimeZone::listIdentifiers(), true)) {
            $errors['schedule.timezone'] = __('Invalid time zone.');

            return null;
        }

        $days = is_array($schedule['days'] ?? null) ? $schedule['days'] : [];
        $out = [];
        $windows = 0;

        foreach (WeeklySchedule::DAYS as $day) {
            $out[$day] = [];
            $ranges = is_array($days[$day] ?? null) ? $days[$day] : [];
            if (count($ranges) > self::MAX_WINDOWS_PER_DAY) {
                $errors['schedule.days.'.$day] = __('At most :max windows per day.', ['max' => (string) self::MAX_WINDOWS_PER_DAY]);

                continue;
            }
            foreach ($ranges as $range) {
                [$from, $to] = is_array($range) ? array_pad(array_values($range), 2, '') : ['', ''];
                $from = (string) $from;
                // An end of 00:00 (what <input type="time"> can express) means midnight at the end of the day.
                $to = (string) $to === '00:00' ? '24:00' : (string) $to;
                if (preg_match('/^([01]\d|2[0-3]):[0-5]\d$/', $from) !== 1
                    || preg_match('/^(([01]\d|2[0-3]):[0-5]\d|24:00)$/', $to) !== 1 || $from >= $to) {
                    $errors['schedule.days.'.$day] = __('Invalid time window: use HH:MM with start before end (an end of 00:00 closes the day).');

                    continue;
                }
                $out[$day][] = [$from, $to];
                $windows++;
            }
        }

        if ($windows === 0 && ! array_filter(array_keys($errors), fn (string $k): bool => str_starts_with($k, 'schedule'))) {
            $errors['schedule'] = __('Add at least one time window or turn the schedule off.');
        }

        return ['timezone' => $timezone, 'days' => $out];
    }
}
