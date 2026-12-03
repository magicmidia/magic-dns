<?php

declare(strict_types=1);

namespace Modules\Core\Support;

use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\Http;
use Modules\Core\Contracts\OutboundDestinations;
use Modules\Core\Settings\GeneralSettings;
use UnexpectedValueException;

/**
 * "Verificar atualizações" (decision of Onda 12): MAGICDNS_UPDATE_URL answers {"version": "x.y.z", "url": "…"}; the
 * daily check stores it and the panel shows a notice while it is newer than the VERSION file.
 */
final class UpdateCheck
{
    public const string CACHE = 'updates:latest';

    public static function url(): string
    {
        return (string) config('services.magicdns_updates.url');
    }

    public static function enabled(): bool
    {
        return self::url() !== '' && app(GeneralSettings::class)->check_updates;
    }

    /**
     * Fetches and stores the latest release.
     *
     * @return array{version: string, url: string}
     *
     * @throws UnexpectedValueException|\Throwable when unreachable, refused or malformed
     */
    public static function run(): array
    {
        $request = Http::timeout(5)->connectTimeout(3)->acceptJson();
        if (app()->bound(OutboundDestinations::class)) {
            $request = app(OutboundDestinations::class)->pin($request, self::url());
        }
        $body = $request->get(self::url())->throw()->json();

        $version = is_array($body) ? ltrim((string) ($body['version'] ?? ''), 'v') : '';
        $link = is_array($body) ? (string) ($body['url'] ?? '') : '';
        if (preg_match('/^\d+\.\d+\.\d+$/', $version) !== 1 || preg_match('#^https?://#i', $link) !== 1) {
            throw new UnexpectedValueException('Malformed update response.');
        }
        $latest = ['version' => $version, 'url' => $link];
        Cache::forever(self::CACHE, $latest);

        return $latest;
    }

    /**
     * The stored release while it is newer than this installation (shared prop), else null.
     *
     * @return array{version: string, url: string}|null
     */
    public static function available(): ?array
    {
        if (! self::enabled()) {
            return null;
        }
        /** @var array{version: string, url: string}|null $latest */
        $latest = Cache::get(self::CACHE);

        return $latest !== null && version_compare($latest['version'], ltrim((string) config('app.version'), 'v'), '>') ? $latest : null;
    }
}
