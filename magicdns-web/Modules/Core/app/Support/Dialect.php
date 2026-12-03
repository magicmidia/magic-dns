<?php

declare(strict_types=1);

namespace Modules\Core\Support;

use Illuminate\Database\Query\Expression;
use Illuminate\Support\Arr;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Str;

/**
 * Database dialect helpers (docs/16 §8.2): PostgreSQL is the default; MySQL and SQLite are accepted with the
 * PostgreSQL-only features (LISTEN/NOTIFY, TimescaleDB, native partitioning, gateway role grants) turned off.
 */
final class Dialect
{
    public static function driver(?string $connection = null): string
    {
        return DB::connection($connection)->getDriverName();
    }

    public static function isPgsql(?string $connection = null): bool
    {
        return self::driver($connection) === 'pgsql';
    }

    /**
     * Default for a JSON column: MySQL only accepts it as an expression (`DEFAULT ('[]')`, 8.0.13+); PostgreSQL and
     * SQLite keep the plain literal, so existing PostgreSQL DDL is unchanged.
     *
     * @param  '[]'|'{}'  $literal
     * @return string|Expression<"('[]')"|"('{}')">
     */
    public static function jsonDefault(string $literal): string|Expression
    {
        return self::driver() === 'mysql' ? new Expression($literal === '[]' ? "('[]')" : "('{}')") : $literal;
    }

    /**
     * pg_notify on PostgreSQL (delivered on commit). Elsewhere the gateway polls (~1 s): revisions (zone serials,
     * filter bundles, node config) need nothing, and events without a revision go to node_command_outbox in the same
     * transaction: node commands (`command` from the payload), `views_changed`, and `zone_changed` when the zone was
     * deleted or left clusters.
     *
     * @param  array<string, mixed>  $payload
     */
    public static function notify(string $channel, array $payload): void
    {
        if (self::isPgsql()) {
            DB::select('SELECT pg_notify(?, ?)', [$channel, json_encode($payload, JSON_THROW_ON_ERROR)]);

            return;
        }

        match (true) {
            $channel === 'magicdns_node_command' => self::outbox((string) $payload['command'], $payload['node_id'] ?? null, Arr::except($payload, ['command', 'node_id'])),
            $channel === 'magicdns_views_changed' => self::outbox('views_changed', null, $payload),
            $channel === 'magicdns_zone_changed' && (isset($payload['deleted']) || isset($payload['removed_clusters'])) => self::outbox('zone_changed', null, $payload),
            default => null,
        };
    }

    /**
     * @param  array<string, mixed>  $payload
     */
    private static function outbox(string $command, ?string $nodeId, array $payload): void
    {
        // The gateway reads each row within seconds; a day keeps the table tiny without a scheduled job.
        DB::table('node_command_outbox')->where('created_at', '<', now()->subDay())->delete();
        DB::table('node_command_outbox')->insert([
            'id' => strtolower((string) Str::ulid()), 'node_id' => $nodeId, 'command' => $command,
            'payload' => json_encode((object) $payload, JSON_THROW_ON_ERROR), 'created_at' => now(),
        ]);
    }

    /**
     * GRANT SELECT on gateway contract views to the NOLOGIN role magicdns_gateway_ro (PostgreSQL only; on MySQL and
     * SQLite the operator grants the gateway user directly, docs/15). No objects = only ensure the role exists.
     */
    public static function grantGatewayRead(string ...$objects): void
    {
        if (! self::isPgsql()) {
            return;
        }

        DB::statement(<<<'SQL'
            DO $$
            BEGIN
                IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'magicdns_gateway_ro') THEN
                    CREATE ROLE magicdns_gateway_ro NOLOGIN;
                END IF;
            END $$
        SQL);
        if ($objects !== []) {
            DB::statement('GRANT SELECT ON '.implode(', ', $objects).' TO magicdns_gateway_ro');
        }
    }
}
