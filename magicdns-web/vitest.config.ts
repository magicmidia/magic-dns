import { fileURLToPath } from 'node:url';
import vue from '@vitejs/plugin-vue';
import { defineConfig } from 'vitest/config';

// Unit and component tests (`npm test`). Separate from vite.config.ts: no Laravel/Tailwind/i18n plugins needed here.
export default defineConfig({
    // Same asset-URL handling as vite.config.ts (absolute /favicon.svg etc. stay plain URLs).
    plugins: [vue({ template: { transformAssetUrls: { base: null, includeAbsolute: false } } })],
    resolve: {
        alias: { '@': fileURLToPath(new URL('./resources/js', import.meta.url)) },
    },
    test: {
        environment: 'jsdom',
        include: ['resources/js/**/*.test.ts', 'Modules/*/resources/js/**/*.test.ts'],
        setupFiles: ['resources/js/test/setup.ts'],
    },
});
