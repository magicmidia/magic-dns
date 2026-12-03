import '../css/app.css';
import './bootstrap';
// FlyonUI JS plugins are imported per component (e.g. 'flyonui/dist/overlay'), never the full bundle.

import { createInertiaApp, router } from '@inertiajs/vue3';
import { i18nVue } from 'laravel-vue-i18n';
import { createApp, h, type DefineComponent } from 'vue';
import { applyPreferences, localizeDates } from '@/composables/preferences';
import { setDefaultTheme } from '@/composables/useTheme';
import type { SharedProps } from '@/types';

const appName = import.meta.env.VITE_APP_NAME || 'MagicDNS';
// Page titles carry the organization name of Settings › Geral (docs/16 C23).
let brand = appName;
const applyShared = (props: SharedProps) => {
    brand = props.app?.organization || appName;
    if (props.app && props.auth) {
        applyPreferences(props);
        setDefaultTheme(props.auth.user?.preferences?.theme, props.app.default_theme);
    }
};
localizeDates();
router.on('navigate', (event) => applyShared(event.detail.page.props as unknown as SharedProps));
const pages = {
    ...import.meta.glob<DefineComponent>('./Pages/**/*.vue'),
    ...import.meta.glob<DefineComponent>('../../Modules/*/resources/js/Pages/**/*.vue'),
};

createInertiaApp({
    title: (title) => (title ? `${title} · ${brand}` : brand),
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
        applyShared(props.initialPage.props as unknown as SharedProps);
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
