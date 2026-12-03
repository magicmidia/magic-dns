<?php

declare(strict_types=1);

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Schema;
use Illuminate\Support\Str;

/**
 * docs/16 C30: read-only query APIs served under /public/v1 (decision 8-15: drafts until published), their keys,
 * hourly call counters (24 h KPIs) and outgoing webhooks. The mock's five APIs are seeded as drafts.
 */
return new class extends Migration
{
    public function up(): void
    {
        Schema::create('public_apis', function (Blueprint $table): void {
            $table->ulid('id')->primary();
            $table->string('name', 120);
            $table->text('description')->nullable();
            $table->string('method', 6)->default('GET');
            // /public/v1/... with {param} segments; unique per method.
            $table->string('path', 255);
            // domains | availability | records | status
            $table->string('source', 20);
            // json | json_text | json_xml
            $table->string('format', 10)->default('json');
            $table->json('fields');
            $table->boolean('include_internal')->default(false);
            $table->boolean('include_reverse')->default(false);
            // public | key | key_origin
            $table->string('auth', 10)->default('public');
            $table->unsignedInteger('rpm')->default(60);
            $table->unsignedInteger('daily_quota')->default(0);
            $table->unsignedInteger('cache_ttl')->default(60);
            $table->string('cors', 1000)->default('*');
            $table->boolean('published')->default(false);
            $table->boolean('log_calls')->default(true);
            $table->timestampsTz();
            $table->unique(['method', 'path']);
        });

        Schema::create('public_api_keys', function (Blueprint $table): void {
            $table->ulid('id')->primary();
            $table->string('name', 120);
            // mdns_pub_xxxx / mdns_int_xxxx: shown in the list; the key itself is only stored as a SHA-256 hash.
            $table->string('prefix', 20);
            $table->char('hash', 64)->unique();
            // public_apis ids; empty = every API.
            $table->json('apis');
            // Site origins (https://host) or CIDRs; ["*"] = anywhere.
            $table->json('origins');
            $table->unsignedInteger('rpm')->default(600);
            $table->timestampTz('expires_at')->nullable();
            $table->timestampTz('revoked_at')->nullable();
            $table->timestampTz('last_used_at')->nullable();
            $table->timestampsTz();
        });

        Schema::create('public_api_stats', function (Blueprint $table): void {
            $table->ulid('id')->primary();
            $table->foreignUlid('public_api_id')->constrained('public_apis')->cascadeOnDelete();
            $table->timestampTz('hour');
            $table->unsignedInteger('calls')->default(0);
            // 401/403/429 answers.
            $table->unsignedInteger('denied')->default(0);
            $table->unique(['public_api_id', 'hour']);
        });

        Schema::create('webhooks', function (Blueprint $table): void {
            $table->ulid('id')->primary();
            $table->string('url', 500);
            // json | chat
            $table->string('format', 10)->default('json');
            $table->text('secret')->nullable();
            $table->unsignedTinyInteger('retries')->default(5);
            $table->unsignedTinyInteger('timeout')->default(5);
            $table->json('events');
            $table->boolean('active')->default(true);
            $table->unsignedSmallInteger('last_status')->nullable();
            $table->timestampTz('last_delivery_at')->nullable();
            $table->timestampsTz();
        });

        $now = now();
        $apis = [
            ['Consulta de domínio (Whois)', 'Situação, servidores DNS, DNSSEC e datas de um domínio gerenciado.', '/public/v1/whois/{dominio}', 'domains', 'json_text', 'public', 60],
            ['Disponibilidade de domínio', 'Informa se o nome já está em uso nesta instância.', '/public/v1/disponibilidade/{dominio}', 'availability', 'json', 'public', 30],
            ['Domínios ativos', 'Lista paginada das zonas externas ativas.', '/public/v1/dominios', 'domains', 'json', 'key', 600],
            ['Consulta de registros (lookup)', 'Resolve um nome e tipo nos servidores autoritativos.', '/public/v1/dns/{nome}/{tipo}', 'records', 'json', 'public', 120],
            ['Status dos servidores', 'Disponibilidade e latência de cada servidor de nomes.', '/public/v1/status', 'status', 'json', 'key_origin', 10],
        ];
        DB::table('public_apis')->insert(array_map(fn (array $a): array => [
            'id' => strtolower((string) Str::ulid()), 'name' => $a[0], 'description' => $a[1], 'method' => 'GET', 'path' => $a[2], 'source' => $a[3],
            'format' => $a[4], 'fields' => json_encode(['status', 'nameservers', 'dnssec', 'dates']), 'auth' => $a[5], 'rpm' => $a[6],
            'daily_quota' => 10000, 'cache_ttl' => 60, 'cors' => '*', 'published' => false, 'log_calls' => true, 'created_at' => $now, 'updated_at' => $now,
        ], $apis));
    }

    public function down(): void
    {
        foreach (['webhooks', 'public_api_stats', 'public_api_keys', 'public_apis'] as $table) {
            Schema::dropIfExists($table);
        }
    }
};
