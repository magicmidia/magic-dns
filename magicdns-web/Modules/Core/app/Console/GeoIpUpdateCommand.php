<?php

declare(strict_types=1);

namespace Modules\Core\Console;

use Illuminate\Console\Command;
use Illuminate\Support\Facades\Http;
use Modules\Core\Support\GeoIp;
use Throwable;

/**
 * Downloads/updates the DB-IP Lite country database (MMDB, CC-BY 4.0) used by the access log (docs/16 C22).
 * Scheduled monthly; DB-IP publishes one file per month, so the previous month is tried when the current one is
 * not out yet.
 */
final class GeoIpUpdateCommand extends Command
{
    protected $signature = 'magicdns:geoip:update';

    protected $description = 'Downloads the DB-IP Lite country database (GeoIP of the access log)';

    public function handle(): int
    {
        foreach ([now(), now()->subMonthNoOverflow()] as $month) {
            $url = str_replace(['{year}', '{month}'], [$month->format('Y'), $month->format('m')], (string) config('services.magicdns_geoip.url'));

            try {
                $response = Http::timeout(120)->connectTimeout(10)->get($url);
            } catch (Throwable $e) {
                $this->warn("{$url}: ".class_basename($e));

                continue;
            }
            if (! $response->successful()) {
                $this->warn("{$url}: HTTP {$response->status()}");

                continue;
            }

            $mmdb = str_ends_with(parse_url($url, PHP_URL_PATH) ?: '', '.gz') ? @gzdecode($response->body()) : $response->body();
            // Every MMDB ends with this metadata marker.
            if (! is_string($mmdb) || ! str_contains(substr($mmdb, -128 * 1024), "\xAB\xCD\xEFMaxMind.com")) {
                $this->error("{$url}: not an MMDB database");

                return self::FAILURE;
            }

            $path = GeoIp::path();
            @mkdir(dirname($path), 0775, true);
            file_put_contents($path.'.tmp', $mmdb);
            rename($path.'.tmp', $path);
            GeoIp::reset();
            $this->info('GeoIP database updated ('.number_format(strlen($mmdb) / 1048576, 1).' MB). Data: DB-IP.com, CC BY 4.0.');

            return self::SUCCESS;
        }

        $this->error('GeoIP database not updated; the access log keeps showing internal/external networks.');

        return self::FAILURE;
    }
}
