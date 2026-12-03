<?php

declare(strict_types=1);

namespace Modules\Zones\Validators;

use Illuminate\Validation\ValidationException;
use Modules\Zones\Data\RecordData;
use Modules\Zones\Enums\RecordType;
use Modules\Zones\Models\Record;
use Modules\Zones\Models\Zone;
use Modules\Zones\Support\DomainName;

/**
 * RFC checks for a record before persistence: owner name, RDATA syntax (docs/14 §3 presentation formats), TTL,
 * CNAME exclusivity (RFC 1034 §3.6.2) and the ALIAS rules. Returns the normalized attributes ready to store.
 */
final class RfcRecordValidator
{
    private const MAX_TTL = 2147483647; // RFC 2181 §8

    private const MAX_TXT = 4096;

    /** SvcParamKeys 0-6 by number (RFC 9460 §14.3.2); higher ones are written `keyNNNNN`. */
    private const SVC_KEYS = ['mandatory', 'alpn', 'no-default-alpn', 'port', 'ipv4hint', 'ech', 'ipv6hint'];

    /**
     * @return array{name: string, type: RecordType, content: string, ttl: int, priority: int|null}
     *
     * @throws ValidationException
     */
    public function validate(Zone $zone, RecordData $data, ?Record $ignore = null): array
    {
        $errors = [];

        $name = DomainName::owner($data->name, $zone->name);
        if ($name === null) {
            $errors['name'] = __('Invalid name or outside the zone.');
        } elseif (($ownerError = $this->ownerError($zone, $name, $data->type)) !== null) {
            $errors['name'] = $ownerError;
        }

        $content = $this->content($data->type, $data->content);
        if ($content === null) {
            $errors['content'] = __('Invalid content for :type record.', ['type' => $data->type->value]);
        }

        if ($data->ttl < 0 || $data->ttl > self::MAX_TTL) {
            $errors['ttl'] = __('TTL must be between 0 and 2147483647.');
        }

        $priority = $data->type->requiresPriority() ? $data->priority : null;
        if ($data->type->requiresPriority() && ($priority === null || $priority < 0 || $priority > 65535)) {
            $errors['priority'] = __('Priority must be between 0 and 65535.');
        }

        if ($data->type === RecordType::ALIAS && $zone->dnssec_enabled) {
            // The node holds no keys to sign the synthesized A/AAAA (docs/14 §3).
            $errors['type'] = __('ALIAS is not allowed in a zone signed with DNSSEC.');
        }

        if ($name !== null && $content !== null && ! $data->disabled) {
            $conflict = $this->ownerConflict($zone, $name, $data->type, $ignore);
            if ($conflict !== null) {
                $errors['name'] = $conflict;
            } elseif ($data->type === RecordType::ALIAS && ($loop = $this->aliasLoop($zone, $name, $content, $ignore)) !== null) {
                $errors['content'] = $loop;
            } else {
                $errors = [...$errors, ...$this->rrsetConflicts($zone, $name, $data->type, $content, $data->ttl, $ignore)];
            }
        }

        if ($errors !== []) {
            throw ValidationException::withMessages($errors);
        }

        /** @var string $name */
        /** @var string $content */
        return ['name' => $name, 'type' => $data->type, 'content' => $content, 'ttl' => $data->ttl, 'priority' => $priority];
    }

    /**
     * RDATA as it is stored (priority apart), or null when invalid: RFC 2136 compares RRs by it (ApplyDynamicUpdateAction).
     */
    public function canonicalContent(RecordType $type, string $content): ?string
    {
        return $this->content($type, $content);
    }

    private function content(RecordType $type, string $content): ?string
    {
        $content = trim($content);

        return match ($type) {
            RecordType::A => filter_var($content, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) !== false ? $content : null,
            RecordType::AAAA => $this->ipv6($content),
            RecordType::CNAME, RecordType::NS, RecordType::MX, RecordType::PTR, RecordType::ALIAS => DomainName::absolute($content),
            RecordType::TXT => $content !== '' && strlen($content) <= self::MAX_TXT && mb_check_encoding($content, 'ASCII')
                ? $content : null,
            RecordType::SRV => $this->srv($this->fields($content)),
            RecordType::CAA => $this->caa($this->fields($content)),
            RecordType::NAPTR => $this->naptr($this->fields($content)),
            RecordType::DS => $this->ds($this->fields($content)),
            RecordType::DNSKEY => $this->dnskey($this->fields($content)),
            RecordType::TLSA => $this->tlsa($this->fields($content)),
            RecordType::SSHFP => $this->sshfp($this->fields($content)),
            RecordType::SVCB, RecordType::HTTPS => $this->svcb($this->fields($content)),
        };
    }

    /**
     * Whitespace-separated fields; a double-quoted string (with backslash escapes) is one field, quotes kept.
     * An unbalanced quote yields no fields, so the record is refused.
     *
     * @return list<string>
     */
    private function fields(string $content): array
    {
        if (! mb_check_encoding($content, 'ASCII')) {
            return [];
        }
        // A field may mix bare and quoted parts (`alpn="h2,h3"`).
        preg_match_all('/(?:[^\s"]+|"(?:[^"\\\\]|\\\\.)*")+/', $content, $m);

        $squash = fn (string $s): string => (string) preg_replace('/\s+/', '', $s);

        return $squash(implode('', $m[0])) === $squash($content) ? $m[0] : [];
    }

    private function int(string $value, int $max): ?int
    {
        return ctype_digit($value) && strlen($value) <= 10 && (int) $value <= $max ? (int) $value : null;
    }

    /**
     * Hex data (may be split by spaces), uppercased; $lengths maps a digest type to its fixed hex length.
     *
     * @param  list<string>  $fields
     * @param  array<int, int>  $lengths
     */
    private function hex(array $fields, int $type, array $lengths): ?string
    {
        $hex = strtoupper(implode('', $fields));

        return $hex !== '' && ctype_xdigit($hex) && strlen($hex) % 2 === 0 && (! isset($lengths[$type]) || strlen($hex) === $lengths[$type])
            ? $hex : null;
    }

    /**
     * "." (no target / root) or an absolute name.
     */
    private function target(string $value): ?string
    {
        return $value === '.' ? '.' : DomainName::absolute($value);
    }

    /**
     * `weight port target.` (priority in its own column, RFC 2782).
     *
     * @param  list<string>  $f
     */
    private function srv(array $f): ?string
    {
        if (count($f) !== 3 || ($weight = $this->int($f[0], 65535)) === null || ($port = $this->int($f[1], 65535)) === null
            || ($target = $this->target($f[2])) === null) {
            return null;
        }

        return "{$weight} {$port} {$target}";
    }

    /**
     * `flags tag "value"` (RFC 8659); `iodef` must be a mailto: or http(s) URL.
     *
     * @param  list<string>  $f
     */
    private function caa(array $f): ?string
    {
        if (count($f) !== 3 || ($flags = $this->int($f[0], 255)) === null || ! preg_match('/^[a-z0-9]{1,15}$/i', $f[1])) {
            return null;
        }
        $tag = strtolower($f[1]);
        $value = str_starts_with($f[2], '"') ? substr($f[2], 1, -1) : $f[2];
        if ($tag === 'iodef' && ! preg_match('#^(mailto:|https?://)\S+$#i', $value)) {
            return null;
        }

        return "{$flags} {$tag} \"{$value}\"";
    }

    /**
     * `order pref "flags" "service" "regexp" replacement.` (RFC 3403 §4.1).
     *
     * @param  list<string>  $f
     */
    private function naptr(array $f): ?string
    {
        if (count($f) !== 6 || ($order = $this->int($f[0], 65535)) === null || ($pref = $this->int($f[1], 65535)) === null
            || ! preg_match('/^"[a-z0-9]*"$/i', $f[2]) || ! str_starts_with($f[3], '"') || ! str_starts_with($f[4], '"')
            || ($replacement = $this->target($f[5])) === null) {
            return null;
        }

        return "{$order} {$pref} ".strtoupper($f[2])." {$f[3]} {$f[4]} {$replacement}";
    }

    /**
     * `keytag alg digesttype hex` (RFC 4034 §5.3); SHA-1/SHA-256/SHA-384 digests have fixed lengths.
     *
     * @param  list<string>  $f
     */
    private function ds(array $f): ?string
    {
        if (count($f) < 4 || ($tag = $this->int($f[0], 65535)) === null || ($alg = $this->int($f[1], 255)) === null
            || ($digestType = $this->int($f[2], 255)) === null
            || ($hex = $this->hex(array_slice($f, 3), $digestType, [1 => 40, 2 => 64, 4 => 96])) === null) {
            return null;
        }

        return "{$tag} {$alg} {$digestType} {$hex}";
    }

    /**
     * `flags protocol alg base64` (RFC 4034 §2.2); protocol is always 3.
     *
     * @param  list<string>  $f
     */
    private function dnskey(array $f): ?string
    {
        if (count($f) < 4 || ($flags = $this->int($f[0], 65535)) === null || $f[1] !== '3' || ($alg = $this->int($f[2], 255)) === null) {
            return null;
        }
        $key = $this->base64(implode('', array_slice($f, 3)));

        return $key === null ? null : "{$flags} 3 {$alg} {$key}";
    }

    /**
     * `usage selector mtype hex` (RFC 6698 §2.2).
     *
     * @param  list<string>  $f
     */
    private function tlsa(array $f): ?string
    {
        if (count($f) < 4 || ($usage = $this->int($f[0], 3)) === null || ($selector = $this->int($f[1], 1)) === null
            || ($mtype = $this->int($f[2], 2)) === null || ($hex = $this->hex(array_slice($f, 3), $mtype, [1 => 64, 2 => 128])) === null) {
            return null;
        }

        return "{$usage} {$selector} {$mtype} {$hex}";
    }

    /**
     * `alg fptype hex` (RFC 4255 / 6594): SHA-1 = 40 hex, SHA-256 = 64 hex.
     *
     * @param  list<string>  $f
     */
    private function sshfp(array $f): ?string
    {
        if (count($f) < 3 || ($alg = $this->int($f[0], 255)) === null || ($fpType = $this->int($f[1], 255)) === null
            || ($hex = $this->hex(array_slice($f, 2), $fpType, [1 => 40, 2 => 64])) === null) {
            return null;
        }

        return "{$alg} {$fpType} {$hex}";
    }

    /**
     * `priority target. [key=value ...]` (RFC 9460 §2.1). AliasMode (priority 0) carries no parameters. Normalized:
     * keys by name (`key0`..`key6` must be spelled by name), ascending key order (§2.2, as on the wire), values unquoted.
     *
     * @param  list<string>  $f
     */
    private function svcb(array $f): ?string
    {
        if (count($f) < 2 || ($priority = $this->int($f[0], 65535)) === null || ($target = $this->target($f[1])) === null
            || ($priority === 0 && count($f) > 2)) {
            return null;
        }

        $params = [];
        foreach (array_slice($f, 2) as $field) {
            [$key, $value] = array_pad(explode('=', $field, 2), 2, null);
            $number = $this->svcKey(strtolower((string) $key));
            if ($value !== null && strlen($value) >= 2 && str_starts_with($value, '"') && str_ends_with($value, '"')) {
                $value = substr($value, 1, -1);
            }
            // Stored unquoted: blanks, quotes, `;` or parentheses inside a value would break the presentation form, and
            // `\` escapes (RFC 9460 Appendix A) would be read differently by the node's parser.
            if ($number === null || isset($params[$number]) || ($value !== null && preg_match('/[\s";()\\\\]/', $value))
                || ($value = $this->svcValue($number, $value)) === null) {
                return null;
            }
            $label = self::SVC_KEYS[$number] ?? "key{$number}";
            $params[$number] = $value === '' ? $label : "{$label}={$value}";
        }
        // Every key listed in `mandatory` must be present in the record (RFC 9460 §8).
        $mandatory = isset($params[0]) ? explode(',', substr($params[0], strlen('mandatory='))) : [];
        if (! array_all($mandatory, fn (string $key): bool => isset($params[(int) $this->svcKey($key)]))) {
            return null;
        }
        ksort($params);

        return trim("{$priority} {$target} ".implode(' ', $params));
    }

    /**
     * SvcParamKey number of a name or `keyNNNNN` (RFC 9460 §14.3.2): null when unknown, 65535 (reserved) or one of the
     * named keys written as a number.
     */
    private function svcKey(string $key): ?int
    {
        $named = array_search($key, self::SVC_KEYS, true);
        if ($named !== false) {
            return $named;
        }
        if (! preg_match('/^key(\d{1,5})$/', $key, $m) || (int) $m[1] < count(self::SVC_KEYS) || (int) $m[1] > 65534) {
            return null;
        }

        return (int) $m[1];
    }

    /**
     * Normalized value ('' = no value), or null when invalid for the key.
     */
    private function svcValue(int $key, ?string $value): ?string
    {
        $list = $value === null || $value === '' ? [] : explode(',', $value);

        return match ($key) {
            0 => $this->svcMandatory($list),
            1 => $list !== [] && array_all($list, fn (string $id): bool => $id !== '' && strlen($id) <= 255) ? (string) $value : null,
            2 => $value === null ? '' : null,
            3 => $value !== null && $this->int($value, 65535) !== null ? (string) (int) $value : null,
            4 => $list !== [] && array_all($list, fn (string $ip): bool => filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) !== false) ? (string) $value : null,
            5 => $this->base64((string) $value),
            6 => $list !== [] && array_all($list, fn (string $ip): bool => filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6) !== false) ? (string) $value : null,
            default => (string) $value,
        };
    }

    /**
     * `mandatory` keys: no `mandatory` itself, no duplicates, ascending (RFC 9460 §8).
     *
     * @param  list<string>  $list
     */
    private function svcMandatory(array $list): ?string
    {
        $numbers = array_map(fn (string $k): ?int => $this->svcKey(strtolower($k)), $list);
        if ($numbers === [] || in_array(null, $numbers, true) || in_array(0, $numbers, true) || count(array_unique($numbers)) !== count($numbers)) {
            return null;
        }
        sort($numbers);

        return implode(',', array_map(fn (?int $n): string => self::SVC_KEYS[(int) $n] ?? "key{$n}", $numbers));
    }

    /**
     * Canonical padded base64 (RFC 4648 §4): missing padding is added; bad characters or non-zero spare bits are
     * refused (the node decodes strictly).
     */
    private function base64(string $value): ?string
    {
        $bare = rtrim($value, '=');
        if (! preg_match('#^[A-Za-z0-9+/]+$#', $bare) || strlen($value) - strlen($bare) > 2 || strlen($bare) % 4 === 1) {
            return null;
        }
        $padded = str_pad($bare, intdiv(strlen($bare) + 3, 4) * 4, '=');
        $decoded = base64_decode($padded, true);

        return $decoded !== false && base64_encode($decoded) === $padded ? $padded : null;
    }

    /**
     * Owner shape: SRV `_service._proto.name`, TLSA `_port._proto.name`, DS only below the apex (delegations).
     */
    private function ownerError(Zone $zone, string $name, RecordType $type): ?string
    {
        return match ($type) {
            RecordType::SRV => preg_match('/^_[^.]+\._[^.]+\./', $name) ? null : __('SRV names look like _service._proto.name.'),
            RecordType::TLSA => preg_match('/^_\d{1,5}\._[a-z0-9-]+\./', $name) ? null : __('TLSA names look like _port._proto.name.'),
            RecordType::DS => $name === $zone->name ? __('DS records belong to delegations, not to the zone apex.') : null,
            default => null,
        };
    }

    /**
     * Canonical (RFC 5952) lowercase compressed form.
     */
    private function ipv6(string $content): ?string
    {
        if (filter_var($content, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6) === false) {
            return null;
        }

        $packed = inet_pton($content);

        return $packed === false ? null : (inet_ntop($packed) ?: null);
    }

    /**
     * RFC 2181 §5: an RRset has no duplicate records and a single TTL.
     *
     * @return array<string, string>
     */
    private function rrsetConflicts(Zone $zone, string $name, RecordType $type, string $content, int $ttl, ?Record $ignore): array
    {
        $rrset = Record::query()
            ->where('zone_id', $zone->id)
            ->where('name', $name)
            ->where('type', $type)
            ->where('disabled', false)
            ->when($ignore, fn ($q) => $q->whereKeyNot($ignore->getKey()))
            ->get(['content', 'ttl']);

        if ($rrset->contains(fn (Record $r): bool => strcasecmp($r->content, $content) === 0)) {
            return ['content' => __('This record already exists.')];
        }

        $existingTtl = $rrset->first()?->ttl;

        return $existingTtl !== null && $existingTtl !== $ttl
            ? ['ttl' => __('All records of the same name and type must share one TTL (:ttl).', ['ttl' => $existingTtl])]
            : [];
    }

    /**
     * No ALIAS chains in a zone (so no loops): the target is neither the owner itself nor another ALIAS owner, and no
     * ALIAS already points at this owner. Checked both ways, so import order does not matter.
     */
    private function aliasLoop(Zone $zone, string $name, string $target, ?Record $ignore): ?string
    {
        if ($target === $name) {
            return __('An ALIAS cannot point to its own name.');
        }

        $other = Record::query()
            ->where('zone_id', $zone->id)
            ->where('type', RecordType::ALIAS)
            ->where('disabled', false)
            ->when($ignore, fn ($q) => $q->whereKeyNot($ignore->getKey()))
            ->where(fn ($q) => $q->where('name', $target)->orWhere('content', $name))
            ->first(['name']);

        return match ($other?->name) {
            null => null,
            $target => __('The target :target is itself an ALIAS; point to the final name.', ['target' => $target]),
            default => __('The ALIAS of :owner points to this name; ALIAS chains are not allowed.', ['owner' => $other->name]),
        };
    }

    /**
     * CNAME exclusivity (RFC 1034 §3.6.2) and ALIAS: one per name, never next to A/AAAA (the node synthesizes them).
     */
    private function ownerConflict(Zone $zone, string $name, RecordType $type, ?Record $ignore): ?string
    {
        if ($type === RecordType::CNAME && $name === $zone->name) {
            return __('CNAME is not allowed at the zone apex.');
        }

        $others = Record::query()
            ->where('zone_id', $zone->id)
            ->where('name', $name)
            ->where('disabled', false)
            ->when($ignore, fn ($q) => $q->whereKeyNot($ignore->getKey()))
            ->pluck('type');

        if ($type === RecordType::CNAME && $others->isNotEmpty()) {
            return __('A CNAME cannot coexist with other records at the same name.');
        }

        if ($type !== RecordType::CNAME && $others->contains(RecordType::CNAME)) {
            return __('This name already has a CNAME record.');
        }

        if ($type === RecordType::ALIAS && $others->contains(fn (RecordType $t): bool => $t === RecordType::ALIAS || $t->isAddress())) {
            return __('An ALIAS cannot coexist with A, AAAA or another ALIAS at the same name.');
        }

        if ($type->isAddress() && $others->contains(RecordType::ALIAS)) {
            return __('This name already has an ALIAS record.');
        }

        return null;
    }
}
