import { usePage } from '@inertiajs/vue3';
import { computed, onBeforeUnmount, onMounted, ref, shallowRef } from 'vue';
import { useAuth } from '@/composables/useAuth';
import { createFrameThrottle } from '@/composables/liveMetrics';
import type { SharedProps } from '@/types';

/** `OverviewTicked` payload (C17): last second of the selected cluster (or all). */
export interface OverviewTick {
    /** Unix seconds. */
    t: number;
    qps: number;
    cache_hit: number | null;
    blocked: number | null;
    errors: number;
    nodes: { online: number; total: number };
}

// One subscription shared by the shell (health indicator) and the Overview page; the latest tick reaches the
// subscribers at most once per second (createFrameThrottle).
const tick = shallowRef<OverviewTick | null>(null);
const connected = ref(false);
let users = 0;
let channel: string | null = null;
let bound = false;
const throttle = createFrameThrottle<OverviewTick>((value) => (tick.value = value));

function subscribe(name: string, attempt = 0) {
    const echo = window.Echo;
    if (!echo) {
        // echo.js loads Echo lazily after the first render; give it a few seconds before settling for polling.
        if (attempt < 10) setTimeout(() => users > 0 && !channel && subscribe(name, attempt + 1), 500);
        return;
    }
    const connection = echo.connector.pusher.connection;
    connected.value = connection.state === 'connected';
    if (!bound) {
        connection.bind('state_change', ({ current }) => (connected.value = current === 'connected'));
        bound = true;
    }
    channel = name;
    // Any event on the channel is a tick (the server's broadcast name is not coupled here); pusher:* are protocol events.
    echo.private(name).listenToAll((event, payload) => {
        if (!event.startsWith('pusher:') && payload && typeof payload === 'object') throttle.push(payload as OverviewTick);
    });
}

function unsubscribe() {
    if (channel) window.Echo?.leave(channel);
    channel = null;
    tick.value = null;
}

/** Live ticks of `overview.{cluster|all}`; `connected` is false without Reverb (callers fall back to polling). */
export function useOverviewChannel() {
    const page = usePage<SharedProps>();
    const { can } = useAuth();
    const name = computed(() => `overview.${page.props.clusterFilter?.selected ?? 'all'}`);

    onMounted(() => {
        users++;
        if (!can('telemetry.view')) return;
        if (channel !== name.value) {
            unsubscribe();
            subscribe(name.value);
        }
    });
    onBeforeUnmount(() => {
        // The shell remounts on every visit: leave only when the next page does not take the channel over.
        users--;
        setTimeout(() => users <= 0 && unsubscribe(), 0);
    });

    return { tick, connected };
}
