<?php

declare(strict_types=1);

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

/**
 * docs/16 C25: one row per backup (scheduled or manual) and per restore.
 */
return new class extends Migration
{
    public function up(): void
    {
        Schema::create('backup_runs', function (Blueprint $table): void {
            $table->ulid('id')->primary();
            $table->string('kind', 10)->default('backup'); // backup | restore
            $table->string('trigger', 10); // schedule | manual | cli
            $table->string('status', 10); // running | ok | failed
            $table->string('destination', 10);
            $table->string('path', 500)->nullable();
            $table->unsignedBigInteger('size_bytes')->nullable();
            $table->json('contents')->nullable();
            $table->boolean('encrypted')->default(false);
            $table->text('error')->nullable();
            $table->char('user_id', 26)->nullable();
            $table->timestampTz('started_at');
            $table->timestampTz('finished_at')->nullable();
            $table->index(['kind', 'started_at']);
        });
    }

    public function down(): void
    {
        Schema::dropIfExists('backup_runs');
    }
};
