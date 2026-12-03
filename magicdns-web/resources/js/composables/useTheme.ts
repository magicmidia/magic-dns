import { useStorage, usePreferredDark } from '@vueuse/core';
import { computed, ref, watchEffect } from 'vue';

type Mode = 'light' | 'dark' | 'system';

// This browser's explicit choice (top bar toggle, Profile save); without one, the user's theme preference or the
// instance default theme (docs/16 C23/C28), set by app.ts from the shared props.
const chosen = useStorage<Mode | null>('magicdns:theme', null, undefined, { writeDefaults: false });
const fallback = ref<Mode>('system');
const mode = computed<Mode>({ get: () => chosen.value ?? fallback.value, set: (value) => (chosen.value = value) });
const prefersDark = usePreferredDark();

export const isDark = computed(() => mode.value === 'dark' || (mode.value === 'system' && prefersDark.value));

watchEffect(() => {
    document.documentElement.dataset.theme = isDark.value ? 'magicdns-dark' : 'magicdns';
});

/** User preference (`null` = none) over the instance default. */
export function setDefaultTheme(userTheme: unknown, instanceTheme: unknown): void {
    const valid = (value: unknown): value is Mode => value === 'light' || value === 'dark' || value === 'system';
    fallback.value = valid(userTheme) ? userTheme : valid(instanceTheme) ? instanceTheme : 'system';
}

export function useTheme() {
    return {
        isDark,
        toggle: () => (mode.value = isDark.value ? 'light' : 'dark'),
        /** Profile → Preferences: the saved theme also applies to this browser right away. */
        mode,
    };
}
