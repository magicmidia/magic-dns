<?php

declare(strict_types=1);

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Schema;
use Modules\Core\Support\Dialect;

/**
 * Immutable audit (docs/16 C12, docs/12 §8): activity_log is append-only. UPDATE always fails; DELETE (and TRUNCATE on
 * PostgreSQL) only inside the retention routine, which raises a per-dialect prune flag in its own transaction:
 * PostgreSQL `SET LOCAL magicdns.audit_prune = 'on'`, MySQL `@magicdns_audit_prune = 'on'`, SQLite a row in
 * `audit_prune`. Hash chain: `chain_seq`/`prev_hash`/`hash` filled by a BEFORE INSERT trigger on PostgreSQL (advisory
 * lock) and by Activity::creating on MySQL/SQLite (no portable sha256 in triggers). Rows older than this migration
 * stay outside the chain.
 */
return new class extends Migration
{
    public function up(): void
    {
        Schema::table('activity_log', function (Blueprint $table): void {
            $table->unsignedBigInteger('chain_seq')->nullable()->unique();
            $table->char('prev_hash', 64)->nullable();
            $table->char('hash', 64)->nullable();
        });

        match (Dialect::driver()) {
            'pgsql' => $this->pgsql(),
            'mysql' => $this->mysql(),
            default => $this->sqlite(),
        };
    }

    public function down(): void
    {
        match (Dialect::driver()) {
            'pgsql' => array_map(DB::statement(...), [
                'DROP TRIGGER IF EXISTS activity_log_chain ON activity_log',
                'DROP TRIGGER IF EXISTS activity_log_immutable ON activity_log',
                'DROP TRIGGER IF EXISTS activity_log_no_truncate ON activity_log',
                'DROP FUNCTION IF EXISTS magicdns_activity_chain()',
                'DROP FUNCTION IF EXISTS magicdns_activity_immutable()',
            ]),
            default => array_map(DB::statement(...), [
                'DROP TRIGGER IF EXISTS activity_log_no_update',
                'DROP TRIGGER IF EXISTS activity_log_no_delete',
            ]),
        };
        Schema::dropIfExists('audit_prune');
        Schema::table('activity_log', function (Blueprint $table): void {
            $table->dropUnique(['chain_seq']);
            $table->dropColumn(['chain_seq', 'prev_hash', 'hash']);
        });
    }

    private function pgsql(): void
    {
        DB::statement(<<<'SQL'
            CREATE OR REPLACE FUNCTION magicdns_activity_immutable() RETURNS trigger LANGUAGE plpgsql AS $$
            BEGIN
                IF TG_OP <> 'UPDATE' AND current_setting('magicdns.audit_prune', true) = 'on' THEN
                    RETURN OLD;
                END IF;
                RAISE EXCEPTION 'activity_log is append-only (%)', TG_OP USING ERRCODE = 'insufficient_privilege';
            END $$
        SQL);
        DB::statement(<<<'SQL'
            CREATE TRIGGER activity_log_immutable BEFORE UPDATE OR DELETE ON activity_log
            FOR EACH ROW EXECUTE FUNCTION magicdns_activity_immutable()
        SQL);
        DB::statement(<<<'SQL'
            CREATE TRIGGER activity_log_no_truncate BEFORE TRUNCATE ON activity_log
            FOR EACH STATEMENT EXECUTE FUNCTION magicdns_activity_immutable()
        SQL);

        // Same canonical line as AuditChain::hash(): fields joined by 0x1F, NULL = ''.
        DB::statement(<<<'SQL'
            CREATE OR REPLACE FUNCTION magicdns_activity_chain() RETURNS trigger LANGUAGE plpgsql AS $$
            DECLARE
                last_seq bigint;
                last_hash text;
            BEGIN
                IF COALESCE((SELECT payload::text FROM settings WHERE "group" = 'logs' AND name = 'audit_hash_chain'), 'true') = 'false' THEN
                    RETURN NEW;
                END IF;
                PERFORM pg_advisory_xact_lock(hashtext('magicdns_audit_chain'));
                SELECT chain_seq, hash INTO last_seq, last_hash
                FROM activity_log WHERE chain_seq IS NOT NULL ORDER BY chain_seq DESC LIMIT 1;
                NEW.chain_seq := COALESCE(last_seq, 0) + 1;
                NEW.prev_hash := last_hash;
                NEW.hash := encode(sha256(convert_to(COALESCE(last_hash, '') || chr(31) || concat_ws(chr(31),
                    COALESCE(NEW.id::text, ''), COALESCE(NEW.log_name, ''), COALESCE(NEW.description, ''),
                    COALESCE(NEW.subject_type, ''), COALESCE(NEW.subject_id::text, ''), COALESCE(NEW.event, ''),
                    COALESCE(NEW.causer_type, ''), COALESCE(NEW.causer_id::text, ''),
                    COALESCE(NEW.attribute_changes::text, ''), COALESCE(NEW.properties::text, ''),
                    COALESCE(NEW.created_at::text, '')), 'UTF8')), 'hex');
                RETURN NEW;
            END $$
        SQL);
        DB::statement(<<<'SQL'
            CREATE TRIGGER activity_log_chain BEFORE INSERT ON activity_log
            FOR EACH ROW EXECUTE FUNCTION magicdns_activity_chain()
        SQL);
    }

    private function mysql(): void
    {
        // TRUNCATE fires no trigger on MySQL: deny DROP to the application user instead (docs/12 §8).
        DB::unprepared(<<<'SQL'
            CREATE TRIGGER activity_log_no_update BEFORE UPDATE ON activity_log FOR EACH ROW
            SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'activity_log is append-only (UPDATE)'
        SQL);
        DB::unprepared(<<<'SQL'
            CREATE TRIGGER activity_log_no_delete BEFORE DELETE ON activity_log FOR EACH ROW
            BEGIN
                IF COALESCE(@magicdns_audit_prune, '') <> 'on' THEN
                    SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'activity_log is append-only (DELETE)';
                END IF;
            END
        SQL);
    }

    private function sqlite(): void
    {
        // Triggers of the main schema cannot see TEMP tables: the prune flag is a regular table, filled only inside
        // the retention transaction.
        Schema::create('audit_prune', function (Blueprint $table): void {
            $table->boolean('on')->default(true);
        });
        DB::unprepared(<<<'SQL'
            CREATE TRIGGER activity_log_no_update BEFORE UPDATE ON activity_log
            BEGIN SELECT RAISE(ABORT, 'activity_log is append-only (UPDATE)'); END
        SQL);
        DB::unprepared(<<<'SQL'
            CREATE TRIGGER activity_log_no_delete BEFORE DELETE ON activity_log
            WHEN NOT EXISTS (SELECT 1 FROM audit_prune)
            BEGIN SELECT RAISE(ABORT, 'activity_log is append-only (DELETE)'); END
        SQL);
    }
};
