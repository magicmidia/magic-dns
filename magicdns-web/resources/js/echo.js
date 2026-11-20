// Reverb endpoint: the server's runtime config (meta tag from app.blade.php) wins over the values baked into the
// build (VITE_REVERB_*), so the same image works in any environment.
const runtime = (() => {
    try {
        return JSON.parse(document.querySelector('meta[name="reverb-config"]')?.getAttribute('content') ?? 'null');
    } catch {
        return null;
    }
})();
const reverb = runtime ?? {
    key: import.meta.env.VITE_REVERB_APP_KEY,
    host: import.meta.env.VITE_REVERB_HOST,
    port: import.meta.env.VITE_REVERB_PORT,
    scheme: import.meta.env.VITE_REVERB_SCHEME,
};

// Echo/Reverb loads only when configured; dynamic import also keeps pusher-js out of the main bundle.
if (reverb.key) {
    Promise.all([import('laravel-echo'), import('pusher-js')]).then(([{ default: Echo }, { default: Pusher }]) => {
        window.Pusher = Pusher;
        window.Echo = new Echo({
            broadcaster: 'reverb',
            key: reverb.key,
            wsHost: reverb.host,
            wsPort: reverb.port ?? 80,
            wssPort: reverb.port ?? 443,
            forceTLS: (reverb.scheme ?? 'https') === 'https',
            enabledTransports: ['ws', 'wss'],
            // Private channels: axios sends the XSRF cookie as header (the page has no csrf meta tag).
            authorizer: (channel) => ({
                authorize: (socketId, callback) => {
                    window.axios
                        .post('/broadcasting/auth', { socket_id: socketId, channel_name: channel.name })
                        .then((response) => callback(null, response.data))
                        .catch((error) => callback(error, null));
                },
            }),
        });
    });
}
