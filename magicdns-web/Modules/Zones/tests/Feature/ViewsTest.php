<?php

declare(strict_types=1);

use App\Models\User;
use Illuminate\Support\Facades\DB;
use Modules\Core\Enums\Role;
use Modules\Core\Models\Team;
use Modules\Core\Support\Dialect;
use Modules\Zones\Models\View;
use Modules\Zones\Models\Zone;

it('manages views through the API with normalized CIDRs and keeps zones per view', function () {
    $api = apiAs(userWithRole(Role::Admin), ['zones:read', 'zones:write']);

    $api->postJson('/api/v1/views', ['name' => 'lan', 'match_cidrs' => ['10.1.2.3/8', 'nope']])
        ->assertUnprocessable()->assertJsonValidationErrors('match_cidrs.1');
    $api->postJson('/api/v1/views', ['name' => 'lan', 'match_cidrs' => []])->assertUnprocessable()->assertJsonValidationErrors('match_cidrs');

    $view = $api->postJson('/api/v1/views', ['name' => 'LAN', 'match_cidrs' => ['10.1.2.3/8', 'fd00::1/8'], 'priority' => 10])
        ->assertCreated()
        ->assertJsonPath('data.name', 'lan')
        ->assertJsonPath('data.match_cidrs', ['10.0.0.0/8', 'fd00::/8'])
        ->json('data');
    $api->putJson('/api/v1/views/lan', ['name' => 'lan', 'match_cidrs' => ['192.168.0.0/16'], 'priority' => 5])->assertOk()->assertJsonPath('data.priority', 5);

    // Same zone name in two views; the API zone list filters by view name.
    $zone = ['name' => 'corp.test', 'soa_primary_ns' => 'ns1.corp.test', 'soa_admin_email' => 'hostmaster@corp.test'];
    $api->postJson('/api/v1/zones', $zone)->assertCreated()->assertJsonPath('data.view', 'default');
    $api->postJson('/api/v1/zones', [...$zone, 'view' => 'lan'])->assertCreated()->assertJsonPath('data.view_id', $view['id']);
    $api->postJson('/api/v1/zones', [...$zone, 'view' => 'lan'])->assertUnprocessable()->assertJsonValidationErrors('name');
    $api->postJson('/api/v1/zones', [...$zone, 'view' => 'ghost'])->assertUnprocessable()->assertJsonValidationErrors('view');
    $api->getJson('/api/v1/zones?filter[view]=lan')->assertOk()->assertJsonCount(1, 'data')->assertJsonPath('data.0.view', 'lan');

    $row = DB::selectOne('SELECT * FROM gw_v1_views WHERE view_id = ?', [$view['id']]);
    // PostgreSQL exposes text[]; MySQL/SQLite keep the JSON text (docs/12 "Multi-banco").
    $cidrs = Dialect::isPgsql() ? $row->match_cidrs : json_decode($row->match_cidrs, true);
    expect([$row->name, $cidrs, (int) $row->priority])->toBe(['lan', Dialect::isPgsql() ? '{192.168.0.0/16}' : ['192.168.0.0/16'], 5]);

    $api->deleteJson('/api/v1/views/lan')->assertUnprocessable()->assertJsonValidationErrors('view');
    $api->deleteJson('/api/v1/views/default')->assertUnprocessable()->assertJsonValidationErrors('view');
    Zone::query()->where('view_id', $view['id'])->delete();
    $api->deleteJson('/api/v1/views/lan')->assertNoContent();
    expect(View::query()->pluck('name')->all())->toBe(['default']);
});

it('keeps the default view nameless of CIDRs and requires zones.manage to change views', function () {
    View::default();

    apiAs(userWithRole(Role::Viewer), ['zones:read', 'zones:write'])->postJson('/api/v1/views', ['name' => 'lan', 'match_cidrs' => ['10.0.0.0/8']])->assertForbidden();
    apiAs(userWithRole(Role::Viewer), ['zones:read'])->getJson('/api/v1/views')->assertOk()->assertJsonCount(1, 'data');

    $this->actingAs(userWithRole(Role::Admin));
    $this->put('/views/default', ['name' => 'default', 'match_cidrs' => ['10.0.0.0/8']])->assertSessionHasErrors('match_cidrs');
    $this->put('/views/default', ['name' => 'other', 'match_cidrs' => []])->assertSessionHasErrors('name');
    $this->post('/views', ['name' => 'default', 'match_cidrs' => ['10.0.0.0/8']])->assertSessionHasErrors('name');
    $this->get('/views')->assertOk()->assertInertia(fn ($page) => $page->component('Zones::Views', false)->has('views', 1));
});

it('refuses view changes to a team-scoped zones.manage (views are global)', function () {
    View::default();
    $zone = Zone::query()->create(['name' => 'corp.test.', 'view_id' => View::default()->id, 'soa_primary_ns' => 'ns1.corp.test.', 'soa_admin_email' => 'hostmaster@corp.test']);
    $operator = User::factory()->create();
    $team = Team::query()->create(['name' => 'corp']);
    $team->users()->attach($operator->id, ['role' => Role::Operator->value]);
    $team->teamScopes()->create(['scope_type' => 'zone', 'scope_id' => $zone->id]);
    $view = ['name' => 'lan', 'match_cidrs' => ['10.0.0.0/8']];

    $this->actingAs($operator)->post('/views', $view)->assertForbidden();
    $this->put('/views/'.View::default()->id, ['name' => 'default', 'match_cidrs' => []])->assertForbidden();
    $this->get('/views')->assertOk()->assertInertia(fn ($page) => $page->where('can.manage', false));

    $api = apiAs($operator, ['zones:read', 'zones:write']);
    $api->postJson('/api/v1/views', $view)->assertForbidden();
    $api->deleteJson('/api/v1/views/default')->assertForbidden();
    $api->getJson('/api/v1/views')->assertOk();
});

it('counts only the zones a team member may see in each view', function () {
    $admin = apiAs(userWithRole(Role::Admin), ['zones:write']);
    foreach (['a.test', 'b.test'] as $name) {
        $admin->postJson('/api/v1/zones', ['name' => $name, 'soa_primary_ns' => 'ns1.corp.test', 'soa_admin_email' => 'hostmaster@corp.test'])->assertCreated();
    }
    $member = User::factory()->create();
    $team = Team::query()->create(['name' => 'a-only']);
    $team->users()->attach($member->id, ['role' => Role::Viewer->value]);
    $team->teamScopes()->create(['scope_type' => 'zone', 'scope_id' => Zone::query()->where('name', 'a.test.')->value('id')]);

    apiAs($member, ['zones:read'])->getJson('/api/v1/views/default')->assertOk()->assertJsonPath('data.zones_count', 1);
    $this->actingAs($member)->get('/views')->assertOk()->assertInertia(fn ($page) => $page->where('views.0.zones_count', 1));
});
