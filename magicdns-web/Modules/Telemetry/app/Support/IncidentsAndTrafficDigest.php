<?php

declare(strict_types=1);

namespace Modules\Telemetry\Support;

use App\Models\User;
use Carbon\CarbonInterface;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Number;
use Modules\Core\Contracts\DigestSection;
use Modules\Core\Enums\Permission;
use Modules\Telemetry\Models\Incident;

/**
 * Weekly digest: incidents (opened in the week and still open) and the week's queries and blocks, for the users who
 * see the Incidents and Query log screens (telemetry.view, a global permission like those screens).
 */
final class IncidentsAndTrafficDigest implements DigestSection
{
    public function sections(User $user, CarbonInterface $from, CarbonInterface $to): array
    {
        if (! $user->checkPermissionTo(Permission::TelemetryView->value)) {
            return [];
        }
        $sections = [];

        $opened = Incident::query()->where('created_at', '>=', $from)->where('created_at', '<', $to)->count();
        $open = Incident::query()->whereIn('status', ['open', 'acknowledged'])
            ->orderByRaw("CASE severity WHEN 'crit' THEN 0 WHEN 'warn' THEN 1 ELSE 2 END")->latest()->get(['title', 'severity']);
        if ($opened > 0 || $open->isNotEmpty()) {
            $sections[] = [
                'title' => __('Incidents: :opened opened this week, :open open now', ['opened' => (string) $opened, 'open' => (string) $open->count()]),
                'lines' => $open->take(5)->map(fn (Incident $i): string => mb_strtoupper($i->severity->value).' · '.$i->title)->values()->all(),
                'url' => url('/incidents'),
            ];
        }

        $traffic = DB::table('query_stats_hourly')->where('bucket', '>=', $from)->where('bucket', '<', $to)
            ->selectRaw('coalesce(sum(total), 0) AS total, coalesce(sum(blocked), 0) AS blocked')->first();
        if ((int) ($traffic->total ?? 0) > 0) {
            $sections[] = [
                'title' => __('Queries: :total, :blocked blocked', ['total' => Number::format((int) $traffic->total), 'blocked' => Number::format((int) $traffic->blocked)]),
                'lines' => [],
                'url' => url('/?period=7d'),
            ];
        }

        return $sections;
    }
}
