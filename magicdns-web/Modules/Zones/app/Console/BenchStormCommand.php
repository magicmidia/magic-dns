<?php

declare(strict_types=1);

namespace Modules\Zones\Console;

use Illuminate\Console\Command;
use Illuminate\Support\Facades\DB;
use Modules\Zones\Actions\CreateZoneAction;
use Modules\Zones\Actions\PublishZoneAction;
use Modules\Zones\Data\ZoneData;
use Modules\Zones\Models\Record;
use Modules\Zones\Models\Zone;

/**
 * Benchmark scenario 4 through the real path (docs/16 C18/B13): revisions published by PublishZoneAction reach the
 * gateway (NOTIFY/polling) → NATS → nodes. Development only.
 */
class BenchStormCommand extends Command
{
    protected $signature = 'magicdns:bench:storm {--rate=1000 : Revisions per minute} {--minutes=5} {--zone=bench-storm.test.}';

    protected $description = 'Publish zone revisions at a fixed rate (benchmark scenario 4)';

    public function handle(CreateZoneAction $create, PublishZoneAction $publish): int
    {
        if (app()->isProduction()) {
            $this->error('magicdns:bench:storm não roda em produção.');

            return self::FAILURE;
        }

        $rate = max(1, (int) $this->option('rate'));
        $total = $rate * max(1, (int) $this->option('minutes'));
        $name = (string) $this->option('zone');
        $zone = Zone::query()->where('name', $name)->first()
            ?? $create->handle(ZoneData::from(['name' => $name, 'soa_primary_ns' => 'ns1.'.$name, 'soa_admin_email' => 'hostmaster@'.rtrim($name, '.')]));

        $interval = 60 / $rate;
        $start = microtime(true);
        $durations = [];
        for ($i = 1; $i <= $total; $i++) {
            $t = microtime(true);
            DB::transaction(function () use ($zone, $publish, $i, $t): void {
                // The change time travels in the record: the watcher (deploy/benchmarks/lib/storm_watch.py)
                // measures change → answer on the node without sharing state with this process.
                Record::query()->updateOrCreate(
                    ['zone_id' => $zone->id, 'name' => 'storm.'.$zone->name, 'type' => 'TXT'],
                    ['content' => sprintf('"rev-%d %.6f"', $i, $t), 'ttl' => 60],
                );
                $publish->handle($zone);
            });
            $durations[] = (microtime(true) - $t) * 1000;

            // Fixed schedule: sleep until the next slot (no drift when a publish is slow).
            $wait = $start + $i * $interval - microtime(true);
            if ($wait > 0) {
                usleep((int) ($wait * 1_000_000));
            }
        }

        sort($durations);
        $this->table(['revisões', 'duração (s)', 'publicação p50 (ms)', 'publicação p99 (ms)'], [[
            $total,
            round(microtime(true) - $start, 1),
            round($durations[(int) floor(0.5 * ($total - 1))], 2),
            round($durations[(int) floor(0.99 * ($total - 1))], 2),
        ]]);

        return self::SUCCESS;
    }
}
