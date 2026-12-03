<?php

declare(strict_types=1);

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

/**
 * docs/16 C29: one row per connected integration type (Zabbix, Grafana, Prometheus, Terraform, Ansible,
 * Elasticsearch). `config` is encrypted (credentials); `info` holds non-secret state (pending deletions, cursors).
 */
return new class extends Migration
{
    public function up(): void
    {
        Schema::create('integrations', function (Blueprint $table): void {
            $table->ulid('id')->primary();
            $table->string('type', 20)->unique();
            $table->text('config');
            $table->boolean('enabled')->default(true);
            $table->timestampTz('last_sync_at')->nullable();
            $table->json('info')->nullable();
            $table->text('last_error')->nullable();
            $table->timestampsTz();
        });
    }

    public function down(): void
    {
        Schema::dropIfExists('integrations');
    }
};
