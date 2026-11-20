<?php

declare(strict_types=1);

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

/**
 * Teams with a role per member and cluster/zone scopes (docs/06, Onda 8: one organization, several teams).
 */
return new class extends Migration
{
    public function up(): void
    {
        Schema::create('teams', function (Blueprint $table): void {
            $table->ulid('id')->primary();
            $table->string('name', 100)->unique();
            $table->text('description')->nullable();
            $table->timestampsTz();
        });

        // Pivot: composite key, no surrogate id (like spatie's model_has_roles).
        Schema::create('team_user', function (Blueprint $table): void {
            $table->foreignUlid('team_id')->constrained('teams')->cascadeOnDelete();
            $table->foreignUlid('user_id')->constrained('users')->cascadeOnDelete();
            $table->string('role', 20);
            $table->primary(['team_id', 'user_id']);
            $table->index('user_id');
        });

        // scope_id points at clusters.id or zones.id (other modules' tables): no FK; stale ids simply match nothing.
        Schema::create('team_scopes', function (Blueprint $table): void {
            $table->ulid('id')->primary();
            $table->foreignUlid('team_id')->constrained('teams')->cascadeOnDelete();
            $table->string('scope_type', 10);
            $table->char('scope_id', 26);
            $table->unique(['team_id', 'scope_type', 'scope_id']);
        });
    }

    public function down(): void
    {
        Schema::dropIfExists('team_scopes');
        Schema::dropIfExists('team_user');
        Schema::dropIfExists('teams');
    }
};
