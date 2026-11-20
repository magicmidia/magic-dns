<!DOCTYPE html>
<html lang="{{ str_replace('_', '-', app()->getLocale()) }}" data-theme="magicdns">
<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <link rel="icon" href="/favicon.svg" type="image/svg+xml">
    @php($reverb = config('broadcasting.default') === 'reverb' ? (array) config('broadcasting.connections.reverb') : [])
    @if (! empty($reverb['key']) && ! empty($reverb['options']['host']) && filter_var(env('REVERB_PUBLIC', true), FILTER_VALIDATE_BOOL))
        {{-- Public Reverb endpoint at runtime (echo.js), so one image serves any environment; VITE_REVERB_* is the fallback. --}}
        <meta name="reverb-config" content="{{ json_encode([
            'key' => $reverb['key'],
            'host' => $reverb['options']['host'],
            'port' => (int) ($reverb['options']['port'] ?? 443),
            'scheme' => $reverb['options']['scheme'] ?? 'https',
        ]) }}">
    @endif
    @vite('resources/js/app.ts')
    @inertiaHead
</head>
<body class="font-sans antialiased">
    @inertia
</body>
</html>
