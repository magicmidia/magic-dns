<?php

declare(strict_types=1);

namespace Modules\Telemetry\Support;

use Illuminate\Support\Facades\DB;
use Modules\Telemetry\Models\Incident;

/**
 * `incident` object of the notifications (docs/11 §6).
 *
 * @phpstan-type Payload array{id: string, severity: string, category: string, title: string, status: string, node: string|null, zone: string|null, created_at: string, url: string}
 */
final class IncidentPayload
{
    /**
     * @return Payload
     */
    public static function from(Incident $incident): array
    {
        // shortcut: reads Nodes'/Zones' tables directly for display names (no read contracts yet).
        return [
            'id' => $incident->id,
            'severity' => $incident->severity->value,
            'category' => $incident->category->value,
            'title' => $incident->title,
            'status' => $incident->status->getValue(),
            'node' => $incident->node_id === null ? null : DB::table('nodes')->where('id', $incident->node_id)->value('name'),
            'zone' => $incident->zone_id === null ? null : DB::table('zones')->where('id', $incident->zone_id)->value('name'),
            'created_at' => $incident->created_at->toIso8601ZuluString(),
            'url' => url('/incidents?selected='.$incident->id),
        ];
    }

    /**
     * Sample sent by the "Send test" button.
     *
     * @return Payload
     */
    public static function sample(): array
    {
        return [
            'id' => '01JTEST0000000000000000000',
            'severity' => 'info',
            'category' => 'test',
            'title' => __('MagicDNS test notification'),
            'status' => 'open',
            'node' => null,
            'zone' => null,
            'created_at' => now()->toIso8601ZuluString(),
            'url' => url('/incidents'),
        ];
    }

    public static function eventLabel(string $event): string
    {
        return match ($event) {
            'opened' => __('opened'),
            'escalated' => __('escalated'),
            'resolved' => __('resolved'),
            default => __('test'),
        };
    }

    /**
     * One-line text for chat channels.
     *
     * @param  Payload  $incident
     */
    public static function text(string $event, array $incident): string
    {
        $where = implode(' · ', array_filter([$incident['node'], $incident['zone']]));

        return sprintf('[%s] %s — %s%s', strtoupper($incident['severity']), $incident['title'], self::eventLabel($event),
            $where === '' ? '' : " ({$where})")."\n".$incident['url'];
    }
}
