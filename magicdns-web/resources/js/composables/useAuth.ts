import { usePage } from '@inertiajs/vue3';
import { computed } from 'vue';
import type { SharedProps } from '@/types';

export function useAuth() {
    const page = usePage<SharedProps>();
    const permissions = computed(() => page.props.auth.permissions);

    return {
        user: computed(() => page.props.auth.user),
        can: (permission: string) => permissions.value.includes(permission),
    };
}
