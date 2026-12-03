<?php

declare(strict_types=1);

use Illuminate\Support\Facades\Cache;
use Inertia\Testing\AssertableInertia;
use Modules\Core\Enums\Role;
use Modules\Core\Models\Activity;
use Modules\Core\Models\Team;
use Modules\Core\Settings\LogSettings;
use Modules\Core\Support\AuditChain;

it('serves the OpenAPI document of /api/v1 only to signed-in users', function () {
    $this->get('/docs/api')->assertRedirect('/login');
    $this->get('/docs/api.json')->assertRedirect('/login');

    $document = $this->actingAs(userWithRole(Role::Viewer))->get('/docs/api.json')->assertOk()->json();

    expect($document['servers'][0]['url'])->toEndWith('/api/v1')
        ->and(array_keys($document['paths']))->toContain('/zones', '/nodes', '/audit', '/incidents')
        ->and(collect(array_keys($document['paths']))->filter(fn (string $path) => str_contains($path, 'internal')))->toBeEmpty()
        ->and($document['components']['securitySchemes'])->not->toBeEmpty()
        ->and($document['paths']['/audit']['get']['description'])->toContain('audit:read');
});

it('lists the activity log with filters, for users.manage only', function () {
    $admin = userWithRole(Role::Admin);
    $this->actingAs($admin);
    $team = Team::query()->create(['name' => 'NOC']);
    $team->update(['name' => 'NOC-2']);
    activity()->log('query log retention changed');

    $this->actingAs(userWithRole(Role::Operator))->get('/audit')->assertForbidden();
    apiAs(userWithRole(Role::Operator), ['audit:read'])->getJson('/api/v1/audit')->assertForbidden();
    apiAs($admin, ['zones:read'])->getJson('/api/v1/audit')->assertForbidden();

    $this->actingAs($admin)->get('/audit?filter[subject_type]=Team')->assertOk()
        ->assertInertia(fn (AssertableInertia $page) => $page->component('Core::Audit', false)->has('entries.data', 2)->where('subjectTypes', ['User', 'Team']));

    $api = apiAs($admin, ['audit:read']);
    $updated = $api->getJson('/api/v1/audit?filter[subject_type]=Team&filter[event]=updated')->assertOk()->json('data');
    expect($updated)->toHaveCount(1)
        ->and($updated[0]['causer']['id'])->toBe($admin->id)
        ->and(collect($updated[0]['changes'])->firstWhere('field', 'name'))->toMatchArray(['old' => 'NOC', 'new' => 'NOC-2']);

    expect($api->getJson('/api/v1/audit?filter[description]=retention')->json('data'))->toHaveCount(1)
        ->and($api->getJson('/api/v1/audit?filter[from]='.now()->addDay()->toIso8601String())->json('data'))->toBeEmpty()
        ->and($api->getJson('/api/v1/audit?filter[causer]='.$admin->id.'&filter[subject_type]=Zone')->json('data'))->toBeEmpty();
});

it('exports the filtered audit as CSV with the chain badge on the page', function () {
    $admin = userWithRole(Role::Admin);
    $this->actingAs($admin);
    Team::query()->create(['name' => 'NOC'])->update(['name' => 'NOC-2']);
    activity()->log('query log retention changed');

    $this->get('/audit')->assertInertia(fn (AssertableInertia $page) => $page->where('chain.ok', true));
    $this->actingAs(userWithRole(Role::Operator))->get('/audit/export')->assertForbidden();

    $csv = $this->actingAs($admin)->get('/audit/export?filter[subject_type]=Team&filter[event]=updated')->assertOk()->streamedContent();
    $lines = array_values(array_filter(explode("\n", $csv)));
    expect($lines)->toHaveCount(2)
        ->and($lines[0])->toBe('created_at,user,action,event,subject_type,subject_id,changes,ip')
        ->and($lines[1])->toContain(',updated,Team,')->toContain('NOC-2');
});

it('verifies the chain on demand and refreshes the cached badge', function () {
    Cache::put(AuditChain::STATUS_CACHE, ['ok' => false, 'broken' => 3, 'checked_at' => now()->subDay()->toIso8601String()]);

    $this->actingAs(userWithRole(Role::Operator))->post('/audit/verify')->assertForbidden();
    $this->actingAs(userWithRole(Role::Admin))->from('/settings/logs')->post('/audit/verify')->assertRedirect('/settings/logs')->assertSessionHas('success');

    expect(AuditChain::status())->toMatchArray(['ok' => true, 'broken' => 0]);
});

it('records sensitive reads in the audit only when the setting is on', function () {
    $admin = userWithRole(Role::Admin);
    $sensitive = fn () => Activity::query()->where('log_name', 'sensitive_read');

    $this->actingAs($admin)->get('/audit/export')->assertOk()->streamedContent();
    expect($sensitive()->count())->toBe(0);

    tap(app(LogSettings::class), fn (LogSettings $s) => $s->log_sensitive_reads = true)->save();
    $this->get('/audit/export')->assertOk()->streamedContent();
    $row = $sensitive()->sole();
    expect($row->causer_id)->toBe($admin->id)->and($row->properties['what'])->toBe('audit_export');
});
