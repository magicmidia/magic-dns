import { useStorage, usePreferredDark } from '@vueuse/core';
import { computed, watchEffect } from 'vue';

type Mode = 'light' | 'dark' | 'system';

const mode = useStorage<Mode>('magicdns-theme', 'system');
const prefersDark = usePreferredDark();

export const isDark = computed(() => mode.value === 'dark' || (mode.value === 'system' && prefersDark.value));

watchEffect(() => {
    document.documentElement.dataset.theme = isDark.value ? 'magicdns-dark' : 'magicdns';
});

export function useTheme() {
    return {
        isDark,
        toggle: () => (mode.value = isDark.value ? 'light' : 'dark'),
        /** Profile → Preferences: the saved theme also applies to this browser right away. */
        mode,
    };
}
