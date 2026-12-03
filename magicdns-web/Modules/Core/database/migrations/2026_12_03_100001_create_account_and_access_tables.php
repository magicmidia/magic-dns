<?php

declare(strict_types=1);

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Schema;
use Modules\Core\Support\Dialect;

/**
 * Accounts, access and personal data of docs/16 C21–C23, C27, C28, C39 and C40.
 */
return new class extends Migration
{
    public function up(): void
    {
        Schema::table('users', function (Blueprint $table): void {
            $table->string('phone', 40)->nullable();
            $table->string('job_title', 100)->nullable();
            $table->string('alternate_email')->nullable();
            // active | invited | suspended (UserStatus)
            $table->string('status', 10)->default('active');
            $table->timestampTz('access_expires_at')->nullable();
            // password | sso | token_only (AuthMethod)
            $table->string('auth_method', 12)->default('password');
            $table->boolean('require_two_factor')->default(false);
            $table->boolean('allow_api_tokens')->default(true);
            $table->boolean('restrict_to_networks')->default(false);
            // true = the global role only applies inside user_zone_scopes (plus team scopes).
            $table->boolean('restrict_zones')->default(false);
            // Password login even when SSO is required (docs/16 C21).
            $table->boolean('emergency_access')->default(false);
            $table->string('sso_subject')->nullable()->unique();
            $table->timestampTz('invited_at')->nullable();
            $table->timestampTz('password_changed_at')->nullable();
            $table->timestampTz('last_login_at')->nullable();
        });

        // Existing accounts start their password age now (C23 expiry).
        DB::table('users')->update(['password_changed_at' => now()]);

        Schema::table('personal_access_tokens', function (Blueprint $table): void {
            // null = every zone the owner may access; otherwise a list of zone ids (C28).
            $table->json('zone_ids')->nullable();
        });

        Schema::create('login_events', function (Blueprint $table): void {
            $table->ulid('id')->primary();
            $table->foreignUlid('user_id')->nullable()->constrained('users')->nullOnDelete();
            $table->string('email')->nullable();
            // login | two_factor | failed | lockout | logout | export | sso
            $table->string('event', 20);
            $table->string('ip', 45)->nullable();
            $table->text('user_agent')->nullable();
            // success | failure
            $table->string('result', 10);
            $table->timestampTz('created_at')->useCurrent();
            $table->index(['user_id', 'created_at']);
            $table->index('created_at');
        });

        Schema::create('password_histories', function (Blueprint $table): void {
            $table->ulid('id')->primary();
            $table->foreignUlid('user_id')->constrained('users')->cascadeOnDelete();
            $table->string('password');
            $table->timestampTz('created_at')->useCurrent();
            $table->index(['user_id', 'created_at']);
        });

        // Pivots: composite key, no surrogate id (like team_user).
        Schema::create('user_zone_scopes', function (Blueprint $table): void {
            $table->foreignUlid('user_id')->constrained('users')->cascadeOnDelete();
            $table->foreignUlid('zone_id')->constrained('zones')->cascadeOnDelete();
            $table->primary(['user_id', 'zone_id']);
        });

        Schema::create('user_favorite_zones', function (Blueprint $table): void {
            $table->foreignUlid('user_id')->constrained('users')->cascadeOnDelete();
            $table->foreignUlid('zone_id')->constrained('zones')->cascadeOnDelete();
            $table->timestampTz('created_at')->useCurrent();
            $table->primary(['user_id', 'zone_id']);
        });

        // Laravel database notifications: the framework generates the UUID id.
        Schema::create('notifications', function (Blueprint $table): void {
            $table->uuid('id')->primary();
            $table->string('type');
            $table->ulidMorphs('notifiable');
            $table->text('data');
            $table->timestampTz('read_at')->nullable();
            $table->timestampsTz();
        });

        Schema::create('bug_reports', function (Blueprint $table): void {
            $table->ulid('id')->primary();
            $table->foreignUlid('user_id')->nullable()->constrained('users')->nullOnDelete();
            $table->string('title', 200);
            $table->string('kind', 20);
            $table->string('severity', 10);
            $table->text('description');
            $table->json('context')->nullable();
            $table->string('status', 10)->default('open');
            $table->timestampsTz();
        });

        if (Dialect::isPgsql()) {
            DB::statement("ALTER TABLE users ADD CONSTRAINT users_status_check CHECK (status IN ('active', 'invited', 'suspended'))");
        }
    }

    public function down(): void
    {
        foreach (['bug_reports', 'notifications', 'user_favorite_zones', 'user_zone_scopes', 'password_histories', 'login_events'] as $table) {
            Schema::dropIfExists($table);
        }
        Schema::table('personal_access_tokens', fn (Blueprint $table) => $table->dropColumn('zone_ids'));
        if (Dialect::isPgsql()) {
            DB::statement('ALTER TABLE users DROP CONSTRAINT IF EXISTS users_status_check');
        }
        Schema::table('users', fn (Blueprint $table) => $table->dropColumn([
            'phone', 'job_title', 'alternate_email', 'status', 'access_expires_at', 'auth_method', 'require_two_factor',
            'allow_api_tokens', 'restrict_to_networks', 'restrict_zones', 'emergency_access', 'sso_subject', 'invited_at',
            'password_changed_at', 'last_login_at',
        ]));
    }
};
