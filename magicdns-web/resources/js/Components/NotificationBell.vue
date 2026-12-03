<script setup lang="ts">
import { router, usePage } from '@inertiajs/vue3';
import { onClickOutside, onKeyStroke } from '@vueuse/core';
import { Bell, CheckCheck } from 'lucide-vue-next';
import { computed, onBeforeUnmount, onMounted, ref, watch } from 'vue';
import type { SharedProps } from '@/types';

/** Notification center (docs/16 C39, M-NOTIF): bell + popover; new entries arrive on the user's private channel. */
interface Item {
    id: string;
    event: string;
    title: string;
    body: string;
    url: string | null;
    severity: 'info' | 'warn' | 'crit';
    read_at: string | null;
    created_at: string | null;
}

const page = usePage<SharedProps>();
const unread = ref(page.props.notifications?.unread ?? 0);
watch(() => page.props.notifications?.unread, (value) => (unread.value = value ?? 0));

const open = ref(false);
const tab = ref<'all' | 'unread'>('all');
const items = ref<Item[]>([]);
const nextCursor = ref<string | null>(null);
const loading = ref(false);
const failed = ref(false);
const root = ref<HTMLElement | null>(null);

const load = async (more = false) => {
    loading.value = true;
    failed.value = false;
    try {
        const params = { ...(tab.value === 'unread' ? { unread: 1 } : {}), ...(more && nextCursor.value ? { cursor: nextCursor.value } : {}) };
        const { data } = await window.axios.get('/notifications', { params });
        items.value = more ? [...items.value, ...data.data] : data.data;
        nextCursor.value = data.next_cursor;
        unread.value = data.unread;
    } catch {
        failed.value = true;
    } finally {
        loading.value = false;
    }
};
watch(tab, () => load());
const toggle = () => {
    open.value = !open.value;
    if (open.value) load();
};
onClickOutside(root, () => (open.value = false));
onKeyStroke('Escape', () => (open.value = false));

// JSON call (204): the popover already holds the new state, no Inertia visit needed.
const post = (url: string) => window.axios.post(url).catch(() => undefined);
const markRead = (item: Item) => {
    if (item.read_at) return;
    item.read_at = new Date().toISOString();
    unread.value = Math.max(0, unread.value - 1);
    if (tab.value === 'unread') items.value = items.value.filter((i) => i.id !== item.id);
    post(`/notifications/${item.id}/read`);
};
const markAll = () => {
    const now = new Date().toISOString();
    items.value = tab.value === 'unread' ? [] : items.value.map((i) => ({ ...i, read_at: i.read_at ?? now }));
    unread.value = 0;
    post('/notifications/read-all');
};
const follow = (item: Item) => {
    markRead(item);
    open.value = false;
    if (item.url) router.visit(item.url);
};

// Live: Laravel's BroadcastNotificationCreated on `App.Models.User.{id}`; without Echo, poll the counter.
const channel = computed(() => (page.props.auth.user ? `App.Models.User.${page.props.auth.user.id}` : null));
let poll: ReturnType<typeof setInterval> | undefined;
let attempts = 0;
let listening: string | null = null;
const receive = (payload: unknown) => {
    const item = payload as Item;
    unread.value++;
    if (open.value) items.value = [{ ...item, read_at: null, created_at: item.created_at ?? new Date().toISOString() }, ...items.value];
    // "Browser notification" preference (docs/16 C28): also a system notification while the tab is in the background.
    if (page.props.auth.user?.preferences?.notify_browser && typeof Notification !== 'undefined' && Notification.permission === 'granted' && document.hidden) {
        new Notification(item.title, { body: item.body, tag: item.id });
    }
};
const subscribe = () => {
    if (!channel.value) return;
    if (window.Echo) {
        window.Echo.private(channel.value).listen('.Illuminate\\Notifications\\Events\\BroadcastNotificationCreated', receive);
        listening = channel.value;
    } else if (attempts++ < 10) {
        // echo.js loads Echo lazily; give it a few seconds before settling for polling.
        setTimeout(subscribe, 500);
    } else {
        poll = setInterval(() => router.reload({ only: ['notifications'] }), 60_000);
    }
};
onMounted(subscribe);
onBeforeUnmount(() => {
    if (listening) window.Echo?.leave(listening);
    clearInterval(poll);
    attempts = 99;
});

const dot: Record<string, string> = { info: 'bg-info', warn: 'bg-warning', crit: 'bg-error' };
const time = (iso: string | null) => (iso ? new Date(iso).toLocaleString() : '');

defineExpose({ unread, items, markRead, markAll, receive, open });
</script>

<template>
  <div ref="root" class="relative">
    <button
      type="button"
      class="btn btn-text btn-sm btn-square relative"
      :aria-label="$t('Notifications') + (unread ? ` (${$t(':count unread', { count: String(unread) })})` : '')"
      :aria-expanded="open"
      aria-controls="notification-popover"
      aria-haspopup="dialog"
      @click="toggle"
    >
      <Bell class="size-4" :stroke-width="1.5" />
      <span v-if="unread" class="bg-accent text-accent-content absolute -right-0.5 -top-0.5 min-w-4 rounded-full px-1 font-mono text-[10px] leading-4" data-test="unread">
        {{ unread > 99 ? '99+' : unread }}
      </span>
    </button>

    <div
      v-if="open"
      id="notification-popover"
      role="dialog"
      :aria-label="$t('Notifications')"
      class="bg-base-100 border-base-300 absolute right-0 top-10 z-50 w-[min(24rem,calc(100vw-1.5rem))] rounded-[13px] border shadow-lg"
    >
      <div class="border-base-300 flex items-center gap-2 border-b px-3 pt-2">
        <div class="tabs tabs-bordered" role="tablist">
          <button type="button" role="tab" class="tab" :class="{ 'tab-active border-primary': tab === 'all' }" :aria-selected="tab === 'all'" @click="tab = 'all'">
            {{ $t('All') }}
          </button>
          <button type="button" role="tab" class="tab" :class="{ 'tab-active border-primary': tab === 'unread' }" :aria-selected="tab === 'unread'" @click="tab = 'unread'">
            {{ $t('Unread') }}
          </button>
        </div>
        <button type="button" class="btn btn-text btn-xs ml-auto" :disabled="!unread" @click="markAll">
          <CheckCheck class="size-3.5" :stroke-width="1.5" /> {{ $t('Mark all as read') }}
        </button>
      </div>

      <ul class="max-h-96 overflow-y-auto" aria-live="polite">
        <li v-for="item in items" :key="item.id" class="border-base-300 border-b last:border-b-0">
          <div class="hover:bg-base-200 flex gap-2 px-3 py-2.5" :class="{ 'bg-primary/5': !item.read_at }">
            <span class="mt-1.5 size-2 shrink-0 rounded-full" :class="item.read_at ? 'bg-base-content/20' : dot[item.severity] ?? 'bg-info'" aria-hidden="true" />
            <button type="button" class="min-w-0 flex-1 text-left" @click="follow(item)">
              <span class="block text-sm" :class="{ 'font-medium': !item.read_at }">{{ item.title }}</span>
              <span class="text-base-content/70 line-clamp-2 block text-xs">{{ item.body }}</span>
              <span class="text-base-content/50 block text-[11px]">{{ time(item.created_at) }}</span>
            </button>
            <button v-if="!item.read_at" type="button" class="btn btn-text btn-xs btn-square shrink-0" :aria-label="$t('Mark as read')" @click="markRead(item)">
              <CheckCheck class="size-3.5" :stroke-width="1.5" />
            </button>
          </div>
        </li>
        <li v-if="loading" class="flex justify-center py-4"><span class="loading loading-spinner loading-sm" :aria-label="$t('Loading')" /></li>
        <li v-else-if="failed" class="text-error px-3 py-6 text-center text-sm" role="alert">{{ $t('Could not load notifications.') }}</li>
        <li v-else-if="!items.length" class="text-base-content/60 px-3 py-6 text-center text-sm">
          {{ tab === 'unread' ? $t('No unread notifications.') : $t('No notifications yet.') }}
        </li>
      </ul>
      <div v-if="nextCursor && !loading" class="border-base-300 border-t p-2 text-center">
        <button type="button" class="btn btn-text btn-xs" @click="load(true)">{{ $t('Load more') }}</button>
      </div>
    </div>
  </div>
</template>
