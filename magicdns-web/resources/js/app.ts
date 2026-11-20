import '../css/app.css';
import './bootstrap';
// FlyonUI JS plugins are imported per component (e.g. 'flyonui/dist/overlay'), never the full bundle.

import { createInertiaApp } from '@inertiajs/vue3';
import { i18nVue } from 'laravel-vue-i18n';
import { createApp, h, type DefineComponent } from 'vue';

const appName = import.meta.env.VITE_APP_NAME || 'MagicDNS';
const pages = {
    ...import.meta.glob<DefineComponent>('./Pages/**/*.vue'),
    ...import.meta.glob<DefineComponent>('../../Modules/*/resources/js/Pages/**/*.vue'),
};

createInertiaApp({
    title: (title) => (title ? `${title} · ${appName}` : appName),
    // 'Zones/Index' → resources/js/Pages; 'Zones::Index' → Modules/Zones/resources/js/Pages.
    resolve: (name) => {
        const [module, page] = name.includes('::') ? name.split('::') : [null, name];
        const path = module
            ? `../../Modules/${module}/resources/js/Pages/${page}.vue`
            : `./Pages/${page}.vue`;
        const resolver = pages[path];
        if (!resolver) {
            throw new Error(`Inertia page not found: ${name}`);
        }
        return resolver();
    },
    setup({ el, App, props, plugin }) {
        createApp({ render: () => h(App, props) })
            .use(plugin)
            .use(i18nVue, {
                lang: document.documentElement.lang.replace('-', '_'),
                resolve: async (lang: string) => {
                    const langs = import.meta.glob<{ default: Record<string, string> }>('../../lang/*.json');
                    return await langs[`../../lang/${lang}.json`]?.();
                },
            })
            .mount(el);
    },
    progress: { color: 'oklch(0.66 0.15 30)' },
});
