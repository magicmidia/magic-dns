import { router } from '@inertiajs/vue3';
import { onMounted, onUnmounted, type Ref } from 'vue';
import { useAuth } from '@/composables/useAuth';

/** `g` + key → page (docs/14 §5), with the permission its route needs. */
const GO_TO: Record<string, { href: string; permission?: string }> = {
    o: { href: '/' },
    z: { href: '/zones', permission: 'zones.view' },
    n: { href: '/topology', permission: 'nodes.view' },
    i: { href: '/incidents', permission: 'telemetry.view' },
    l: { href: '/logs', permission: 'telemetry.view' },
};

export function isTypingTarget(target: EventTarget | null): boolean {
    const el = target instanceof HTMLElement ? target : null;
    return !!el && (el.isContentEditable || ['INPUT', 'TEXTAREA', 'SELECT'].includes(el.tagName));
}

/**
 * Global keyboard shortcuts of the app shell. Ctrl/Cmd+K works everywhere; the single-key ones never fire while a text
 * field has focus or a dialog is open.
 */
export function useGlobalShortcuts(palette: Ref<boolean>, help: Ref<boolean>) {
    const { can } = useAuth();
    let goPending = false;
    let goTimer: ReturnType<typeof setTimeout> | undefined;

    function onKeydown(event: KeyboardEvent) {
        const otherDialog = [...document.querySelectorAll('dialog[open]')].some((d) => !d.hasAttribute('data-palette'));

        if ((event.ctrlKey || event.metaKey) && !event.altKey && event.key.toLowerCase() === 'k') {
            if (otherDialog) return;
            event.preventDefault();
            palette.value = !palette.value;
            return;
        }
        if (event.defaultPrevented || event.ctrlKey || event.metaKey || event.altKey || isTypingTarget(event.target)) return;
        if (otherDialog || palette.value) return;

        if (goPending) {
            goPending = false;
            clearTimeout(goTimer);
            const target = GO_TO[event.key.toLowerCase()];
            if (target && (!target.permission || can(target.permission))) {
                event.preventDefault();
                router.visit(target.href);
            }
            return;
        }

        if (event.key === 'g') {
            goPending = true;
            goTimer = setTimeout(() => (goPending = false), 1000);
        } else if (event.key === '?') {
            event.preventDefault();
            help.value = true;
        } else if (event.key === '/') {
            const search = document.querySelector<HTMLElement>('main [data-page-search], main input[type="search"]');
            if (search) {
                event.preventDefault();
                search.focus();
            }
        }
    }

    onMounted(() => window.addEventListener('keydown', onKeydown));
    onUnmounted(() => {
        window.removeEventListener('keydown', onKeydown);
        clearTimeout(goTimer);
    });
}
