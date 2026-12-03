<?php

declare(strict_types=1);

namespace Modules\Zones\Http\Controllers;

use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use Illuminate\Validation\Rule;
use Modules\Zones\Actions\ApplyDynamicUpdateAction;
use Modules\Zones\Models\Zone;

/**
 * `POST /internal/v1/zones/{zone_id}/update` (docs/16 §2.7, B4 → C3): RFC 2136 UPDATE already TSIG-verified by the node.
 * 404 = unknown zone, 422 = malformed body; otherwise 200 `{rcode, serial, message}` (the RCODE carries refusals).
 */
final class InternalDynamicUpdateController
{
    public function __invoke(string $zoneId, Request $request, ApplyDynamicUpdateAction $apply): JsonResponse
    {
        $zone = Zone::query()->find(strtolower($zoneId));
        abort_if($zone === null, 404);

        $data = $request->validate([
            'node_id' => ['required', 'string', 'max:26'],
            'key_name' => ['required', 'string', 'max:255'],
            'client_ip' => ['nullable', 'string', 'max:64'],
            'prerequisites' => ['present', 'array', 'max:100'],
            'prerequisites.*.kind' => ['required', Rule::in(['rrset_exists', 'rrset_exists_value', 'rrset_absent', 'name_in_use', 'name_not_in_use'])],
            'prerequisites.*.name' => ['required', 'string', 'max:255'],
            'prerequisites.*.type' => ['nullable', 'string', 'max:16'],
            'prerequisites.*.contents' => ['nullable', 'array', 'max:100'],
            'prerequisites.*.contents.*' => ['string', 'max:4096'],
            'ops' => ['present', 'array', 'max:1000'],
            'ops.*.kind' => ['required', Rule::in(['add', 'delete_rrset', 'delete_name', 'delete_rr'])],
            'ops.*.record' => ['required', 'array'],
            'ops.*.record.name' => ['required', 'string', 'max:255'],
            'ops.*.record.type' => ['nullable', 'string', 'max:16'],
            'ops.*.record.content' => ['nullable', 'string', 'max:4096'],
            'ops.*.record.ttl' => ['nullable', 'integer', 'between:0,2147483647'],
            'ops.*.record.priority' => ['nullable', 'integer', 'between:0,65535'],
        ]);

        /** @var list<array{kind: string, name: string, type?: string|null, contents?: list<string>|null}> $prerequisites */
        $prerequisites = array_values($data['prerequisites']);
        /** @var list<array{kind: string, record: array{name: string, type?: string|null, content?: string|null, ttl?: int|null, priority?: int|null}}> $ops */
        $ops = array_values($data['ops']);

        return response()->json($apply->handle($zone, $data['key_name'], $data['node_id'], self::ip((string) ($data['client_ip'] ?? '')), $prerequisites, $ops));
    }

    /**
     * Text IP, or the proto `bytes` field as base64 (4 or 16 octets).
     */
    private static function ip(string $value): string
    {
        if ($value === '' || filter_var($value, FILTER_VALIDATE_IP) !== false) {
            return $value;
        }
        $raw = base64_decode($value, true);

        return is_string($raw) && in_array(strlen($raw), [4, 16], true) ? (string) inet_ntop($raw) : '';
    }
}
