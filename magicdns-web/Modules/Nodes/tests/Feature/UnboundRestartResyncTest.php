<?php

declare(strict_types=1);

use Illuminate\Support\Facades\Queue;
use Inertia\Testing\AssertableInertia as Assert;
use Modules\Core\Enums\Role;
use Modules\Drivers\Engines\Unbound\UnboundControl;
use Modules\Drivers\Support\DriverConnection;
use Modules\Nodes\Jobs\PollDriverHealthJob;
use Modules\Nodes\Jobs\SyncFiltersToDriverJob;
use Modules\Nodes\Models\Node;
use Modules\Nodes\States\Online;
use Modules\Nodes\Support\NodeDriver;

it('resyncs a managed Unbound node when its uptime goes down (restart lost the control-channel changes)', function () {
    $control = new class implements UnboundControl
    {
        public int $uptime = 5000;

        public function run(DriverConnection $connection, string $command): string
        {
            return $command === 'status' ? "version: 1.22.0\nuptime: {$this->uptime} seconds\n" : "total.num.queries=1\n";
        }
    };
    app()->instance(UnboundControl::class, $control);
    Queue::fake();
    $node = Node::query()->create(['name' => 'unbound1', 'role' => 'external', 'driver_type' => 'unbound', 'sync_mode' => 'managed', 'endpoint' => '192.0.2.10:8953']);
    $node->status->transitionTo(Online::class);
    $poll = fn () => (new PollDriverHealthJob($node->id))->handle(app(NodeDriver::class));

    $poll();
    $control->uptime = 6000;
    $poll();
    Queue::assertNothingPushed();

    $control->uptime = 12;
    $poll();
    Queue::assertPushed(SyncFiltersToDriverJob::class, 1);
});

it('offers the magic-dnsd nodes as RPZ sources on the drivers page', function () {
    $native = Node::query()->create(['name' => 'ns1.edge', 'role' => 'primary', 'ipv4' => '192.0.2.53']);
    Node::query()->create(['name' => 'no-address', 'role' => 'secondary']);

    $this->actingAs(userWithRole(Role::Admin))->get('/drivers')
        ->assertInertia(fn (Assert $page) => $page->where('rpz_source_nodes', [['id' => $native->id, 'name' => 'ns1.edge', 'address' => '192.0.2.53']]));
});
