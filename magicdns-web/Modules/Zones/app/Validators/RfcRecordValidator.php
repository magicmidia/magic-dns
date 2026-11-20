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
 * RFC checks for a record before persistence: owner name, RDATA syntax, TTL and CNAME exclusivity (RFC 1034 §3.6.2).
 * Returns the normalized attributes ready to store.
 */
final class RfcRecordValidator
{
    private const MAX_TTL = 2147483647; // RFC 2181 §8

    private const MAX_TXT = 4096;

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

        if ($name !== null && $content !== null && ! $data->disabled) {
            $conflict = $this->cnameConflict($zone, $name, $data->type, $ignore);
            if ($conflict !== null) {
                $errors['name'] = $conflict;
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

    private function content(RecordType $type, string $content): ?string
    {
        $content = trim($content);

        return match ($type) {
            RecordType::A => filter_var($content, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) !== false ? $content : null,
            RecordType::AAAA => $this->ipv6($content),
            RecordType::CNAME, RecordType::NS, RecordType::MX => DomainName::absolute($content),
            RecordType::TXT => $content !== '' && strlen($content) <= self::MAX_TXT && mb_check_encoding($content, 'ASCII')
                ? $content : null,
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

    private function cnameConflict(Zone $zone, string $name, RecordType $type, ?Record $ignore): ?string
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

        return null;
    }
}
