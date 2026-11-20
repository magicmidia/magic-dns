<script setup lang="ts">
import { Link, router, usePage } from '@inertiajs/vue3';
import { Bell, KeyRound, LayoutDashboard, LockKeyhole, ListFilter, LogOut, Menu, Moon, Network, Plug, Regex, ScrollText, Settings, Share2, ShieldBan, Siren, Sun, UserRound, Users, UsersRound, X } from 'lucide-vue-next';
import { computed, ref, watch } from 'vue';
import AppLogo from '@/Components/AppLogo.vue';
import { useAuth } from '@/composables/useAuth';
import { useTheme } from '@/composables/useTheme';
import type { SharedProps } from '@/types';

defineProps<{ title?: string }>();

const page = usePage<SharedProps>();
const { user, can } = useAuth();
const { isDark, toggle } = useTheme();
const drawerOpen = ref(false);
const openIncidents = computed(() => page.props.openIncidents ?? 0);

// Blueprint §4.2 groups; only screens delivered so far are listed (see ROADMAP).
const groups = computed(() => [
    {
        label: 'Operation',
        items: [
            { label: 'Overview', href: '/', icon: LayoutDashboard, show: true },
            { label: 'Topology & Replication', href: '/topology', icon: Share2, show: can('nodes.view') },
            { label: 'Incident Center', href: '/incidents', icon: Siren, show: can('telemetry.view'), badge: openIncidents.value },
            { label: 'Query Logs', href: '/logs', icon: ScrollText, show: can('telemetry.view') },
        ],
    },
    {
        label: 'DNS & Network',
        items: [
            { label: 'Zones & Records', href: '/zones', icon: Network, show: can('zones.view') },
            { label: 'Drivers & Integrations', href: '/drivers', icon: Plug, show: can('nodes.view') },
        ],
    },
    {
        label: 'Security & Filters',
        items: [
            { label: 'Blocklists', href: '/filtering/blocklists', icon: ShieldBan, show: can('filtering.view') },
            { label: 'Policies & Clients', href: '/filtering/policies', icon: ListFilter, show: can('filtering.view') },
            { label: 'Custom Rules', href: '/filtering/rules', icon: Regex, show: can('filtering.view') },
            { label: 'TSIG Keys', href: '/security/tsig-keys', icon: KeyRound, show: can('security.manage') },
            { label: 'TLS Certificates', href: '/security/certificates', icon: LockKeyhole, show: can('security.manage') },
        ],
    },
    {
        label: 'System',
        items: [
            { label: 'Users', href: '/users', icon: Users, show: can('users.manage') },
            { label: 'Teams', href: '/teams', icon: UsersRound, show: can('users.manage') },
            { label: 'Settings', href: '/settings', icon: Settings, show: can('settings.manage') },
        ],
    },
].map((g) => ({ ...g, items: g.items.filter((i) => i.show) })).filter((g) => g.items.length));

const isActive = (href: string) => (href === '/' ? page.url === '/' : page.url.startsWith(href));

const flash = ref<string | null>(null);
watch(
    () => page.props.flash.success,
    (message) => {
        flash.value = message;
        if (message) setTimeout(() => (flash.value = null), 4000);
    },
    { immediate: true },
);

router.on('navigate', () => (drawerOpen.value = false));
</script>

<template>
  <div class="bg-base-200 text-base-content min-h-screen lg:flex">
    <aside
      class="bg-base-100 border-base-300 fixed inset-y-0 left-0 z-40 flex w-64 flex-col border-r transition-transform lg:static lg:translate-x-0"
      :class="drawerOpen ? 'translate-x-0' : '-translate-x-full'"
    >
      <div class="flex h-14 items-center justify-between px-4">
        <Link href="/"><AppLogo /></Link>
        <button class="btn btn-text btn-sm btn-square lg:hidden" :aria-label="$t('Close menu')" @click="drawerOpen = false">
          <X class="size-4" :stroke-width="1.5" />
        </button>
      </div>
      <nav class="flex-1 space-y-5 overflow-y-auto px-3 py-2">
        <div v-for="group in groups" :key="group.label">
          <p class="text-base-content/50 px-2 pb-1 text-xs font-medium uppercase tracking-wide">{{ $t(group.label) }}</p>
          <Link
            v-for="item in group.items"
            :key="item.href"
            :href="item.href"
            class="flex items-center gap-2 rounded-lg px-2 py-1.5 text-sm"
            :class="isActive(item.href) ? 'bg-primary/10 text-primary font-medium' : 'hover:bg-base-200'"
          >
            <component :is="item.icon" class="size-4" :stroke-width="1.5" />
            {{ $t(item.label) }}
            <span
              v-if="'badge' in item && item.badge"
              class="badge badge-error badge-sm ml-auto font-mono"
              :aria-label="$t(':count open incidents', { count: String(item.badge) })"
            >{{ item.badge }}</span>
          </Link>
        </div>
      </nav>
      <p class="text-base-content/40 px-4 py-3 font-mono text-xs">v{{ page.props.app.version }}</p>
    </aside>
    <div v-if="drawerOpen" class="fixed inset-0 z-30 bg-black/30 lg:hidden" @click="drawerOpen = false" />

    <div class="flex min-w-0 flex-1 flex-col">
      <header class="bg-base-200/90 border-base-300 sticky top-0 z-20 flex h-14 items-center gap-3 border-b px-4 backdrop-blur">
        <button class="btn btn-text btn-sm btn-square lg:hidden" :aria-label="$t('Open menu')" @click="drawerOpen = true">
          <Menu class="size-5" :stroke-width="1.5" />
        </button>
        <h1 class="truncate text-sm font-medium">{{ title }}</h1>
        <div class="ml-auto flex items-center gap-1">
          <Link
            v-if="page.props.openIncidents !== null"
            href="/incidents"
            class="btn btn-text btn-sm btn-square relative"
            :aria-label="$t(':count open incidents', { count: String(openIncidents) })"
          >
            <Bell class="size-4" :stroke-width="1.5" />
            <span v-if="openIncidents" class="bg-error text-error-content absolute -right-0.5 -top-0.5 min-w-4 rounded-full px-1 font-mono text-[10px] leading-4">
              {{ openIncidents > 99 ? '99+' : openIncidents }}
            </span>
          </Link>
          <button class="btn btn-text btn-sm btn-square" :aria-label="$t('Toggle theme')" @click="toggle">
            <Sun v-if="isDark" class="size-4" :stroke-width="1.5" />
            <Moon v-else class="size-4" :stroke-width="1.5" />
          </button>
          <Link href="/profile" class="btn btn-text btn-sm gap-2">
            <UserRound class="size-4" :stroke-width="1.5" />
            <span class="hidden sm:inline">{{ user?.name }}</span>
          </Link>
          <Link href="/logout" method="post" as="button" class="btn btn-text btn-sm btn-square" :aria-label="$t('Log out')">
            <LogOut class="size-4" :stroke-width="1.5" />
          </Link>
        </div>
      </header>

      <main class="mx-auto w-full max-w-7xl flex-1 p-4 lg:p-6">
        <slot />
      </main>
    </div>

    <div v-if="flash" class="fixed bottom-4 right-4 z-50" role="status">
      <div class="alert alert-soft alert-success shadow-sm">{{ flash }}</div>
    </div>
  </div>
</template>
