<script setup lang="ts">
import { Link, router, usePage } from '@inertiajs/vue3';
import { onClickOutside, onKeyStroke, useLocalStorage, useMediaQuery } from '@vueuse/core';
import { trans } from 'laravel-vue-i18n';
import { Boxes, Bug, ChevronDown, CircleArrowUp, LogOut, Menu, Moon, PanelLeftClose, PanelLeftOpen, Search, Siren, Sun, UserRound, X } from 'lucide-vue-next';
import { computed, ref, watch } from 'vue';
import AppLogo from '@/Components/AppLogo.vue';
import BugReportDialog from '@/Components/BugReportDialog.vue';
import CommandPalette from '@/Components/CommandPalette.vue';
import NotificationBell from '@/Components/NotificationBell.vue';
import ShortcutHelp from '@/Components/ShortcutHelp.vue';
import { useAuth } from '@/composables/useAuth';
import { useGlobalShortcuts } from '@/composables/useGlobalShortcuts';
import { healthLevel } from '@/composables/liveMetrics';
import { CLUSTER_SCOPED_PATHS, useNavigation } from '@/composables/useNavigation';
import { useOverviewChannel } from '@/composables/useOverviewChannel';
import { useTheme } from '@/composables/useTheme';
import type { SharedProps } from '@/types';

defineProps<{ title?: string }>();

const page = usePage<SharedProps>();
const { user, can } = useAuth();
const { isDark, toggle } = useTheme();
// Only screens delivered so far are listed (see ROADMAP); the palette also reaches the pages linked from elsewhere.
const { groups } = useNavigation();
const drawerOpen = ref(false);
const paletteOpen = ref(false);
const helpOpen = ref(false);
const openIncidents = computed(() => page.props.openIncidents ?? 0);
// Below lg the sidebar is an off-canvas drawer: closed = out of the tab order too.
const isDesktop = useMediaQuery('(min-width: 1024px)');
const isMac = typeof navigator !== 'undefined' && /Mac|iPhone|iPad/.test(navigator.platform);

useGlobalShortcuts(paletteOpen, helpOpen);
const bugOpen = ref(false);
const userMenuOpen = ref(false);
const userMenu = ref<HTMLElement | null>(null);
onClickOutside(userMenu, () => (userMenuOpen.value = false));
onKeyStroke('Escape', () => {
    drawerOpen.value = false;
    userMenuOpen.value = false;
});

// Collapsed (icons only) applies from lg up; the off-canvas drawer below lg always shows labels.
const collapsed = useLocalStorage('magicdns:sidebar-collapsed', false);
const mini = computed(() => isDesktop.value && collapsed.value);
onKeyStroke('b', (event) => {
    if (!(event.ctrlKey || event.metaKey) || event.altKey || (event.target as HTMLElement | null)?.isContentEditable) return;
    event.preventDefault();
    collapsed.value = !collapsed.value;
});

// Global cluster selector (Q5): the preference is saved server-side, then the current page reloads its props.
const clusterFilter = computed(() => page.props.clusterFilter ?? null);
const clusterScoped = computed(() => CLUSTER_SCOPED_PATHS.includes(page.url.split(/[?#]/)[0]));
const selectCluster = (event: Event) => {
    const value = (event.target as HTMLSelectElement).value;
    router.put('/preferences', { cluster_id: value || null }, { preserveScroll: true });
};

// Health indicator: shared prop, advanced by the Overview channel's ticks while connected.
const { tick } = useOverviewChannel();
const health = computed(() => tick.value?.nodes ?? (can('nodes.view') ? page.props.clusterHealth : null) ?? null);
const level = computed(() => (health.value ? healthLevel(health.value.online, health.value.total) : 'unknown'));
const levelDot: Record<string, string> = { ok: 'bg-success', degraded: 'bg-warning', down: 'bg-error', unknown: 'bg-base-content/30' };
const healthLabel = computed(() =>
    health.value ? trans(':online/:total nodes online', { online: String(health.value.online), total: String(health.value.total) }) : '',
);

const isActive = (href: string) => (href === '/' ? page.url === '/' : page.url.startsWith(href));

const flash = ref<{ message: string; error: boolean } | null>(null);
watch(
    () => [page.props.flash.success, page.props.flash.error] as const,
    ([success, error]) => {
        const message = error ?? success;
        flash.value = message ? { message, error: Boolean(error) } : null;
        if (message) setTimeout(() => (flash.value = null), error ? 8000 : 4000);
    },
    { immediate: true },
);

router.on('navigate', () => (drawerOpen.value = false));
</script>

<template>
  <div class="bg-base-200 text-base-content min-h-screen lg:flex">
    <aside
      id="app-sidebar"
      class="bg-base-100 border-base-300 fixed inset-y-0 left-0 z-40 flex w-64 max-w-[85vw] flex-col border-r transition-[transform,width] lg:sticky lg:top-0 lg:h-screen lg:translate-x-0"
      :class="[drawerOpen ? 'translate-x-0' : '-translate-x-full', mini ? 'lg:w-16' : '']"
      :inert="!isDesktop && !drawerOpen"
      :aria-label="$t('Main navigation')"
    >
      <div class="flex h-14 items-center justify-between" :class="mini ? 'justify-center px-2' : 'px-4'">
        <Link href="/" :aria-label="$t('Overview')" :class="mini ? 'w-7 overflow-hidden' : ''"><AppLogo /></Link>
        <button class="btn btn-text btn-sm btn-square lg:hidden" :aria-label="$t('Close menu')" @click="drawerOpen = false">
          <X class="size-4" :stroke-width="1.5" />
        </button>
      </div>
      <nav class="flex-1 space-y-5 overflow-y-auto overflow-x-hidden py-2" :class="mini ? 'px-2' : 'px-3'">
        <div v-for="group in groups" :key="group.label" role="group" :aria-label="$t(group.label)">
          <p v-if="!mini" class="text-base-content/50 px-2 pb-1 text-xs font-medium uppercase tracking-wide" aria-hidden="true">{{ $t(group.label) }}</p>
          <hr v-else class="border-base-300 mx-1 mb-2" />
          <Link
            v-for="item in group.items"
            :key="item.href"
            :href="item.href"
            class="relative flex items-center gap-2 rounded-lg py-1.5 text-sm"
            :class="[isActive(item.href) ? 'bg-primary/10 text-primary font-medium' : 'hover:bg-base-200', mini ? 'justify-center px-0' : 'px-2']"
            :aria-current="isActive(item.href) ? 'page' : undefined"
            :title="mini ? $t(item.label) : undefined"
            :aria-label="mini ? $t(item.label) : undefined"
          >
            <component :is="item.icon" class="size-4 shrink-0" :stroke-width="1.5" />
            <span v-if="!mini" class="truncate">{{ $t(item.label) }}</span>
            <span
              v-if="item.badge && !mini"
              class="badge badge-error badge-sm ml-auto font-mono"
              :aria-label="$t(':count open incidents', { count: String(item.badge) })"
            >{{ item.badge }}</span>
            <span v-else-if="item.badge" class="bg-error absolute right-2 top-1 size-1.5 rounded-full" aria-hidden="true" />
          </Link>
        </div>
      </nav>
      <div class="border-base-300 flex items-center gap-2 border-t py-2" :class="mini ? 'flex-col px-2' : 'px-4'">
        <!-- Version and the instance environment (Settings › Geral), as the mock's "v1.0 · Instância Produção". -->
        <p class="text-base-content/40 min-w-0 flex-1 truncate text-xs" :title="`${page.props.app.organization ?? 'MagicDNS'} v${page.props.app.version}`">
          <span class="font-mono">v{{ page.props.app.version }}</span>
          <template v-if="page.props.app.environment && !mini"> · {{ $t(`setting.environment.${page.props.app.environment}`) }}</template>
        </p>
        <a
          v-if="page.props.app.update"
          :href="page.props.app.update.url"
          target="_blank"
          rel="noopener noreferrer"
          class="link link-hover text-primary flex shrink-0 items-center gap-1 font-mono text-xs"
          :title="$t('MagicDNS :version is available', { version: page.props.app.update.version })"
          :aria-label="$t('MagicDNS :version is available', { version: page.props.app.update.version })"
        >
          <CircleArrowUp class="size-3.5" :stroke-width="1.5" aria-hidden="true" /><span v-if="!mini">v{{ page.props.app.update.version }}</span>
        </a>
        <button
          type="button"
          class="btn btn-text btn-xs btn-square max-lg:hidden"
          :aria-label="collapsed ? $t('Expand sidebar') : $t('Collapse sidebar')"
          :aria-expanded="!collapsed"
          aria-controls="app-sidebar"
          :title="`${collapsed ? $t('Expand sidebar') : $t('Collapse sidebar')} (${isMac ? '⌘B' : 'Ctrl B'})`"
          @click="collapsed = !collapsed"
        >
          <PanelLeftOpen v-if="collapsed" class="size-4" :stroke-width="1.5" />
          <PanelLeftClose v-else class="size-4" :stroke-width="1.5" />
        </button>
      </div>
    </aside>
    <div v-if="drawerOpen" class="fixed inset-0 z-30 bg-black/30 lg:hidden" @click="drawerOpen = false" />

    <div class="flex min-w-0 flex-1 flex-col">
      <header class="bg-base-200/90 border-base-300 sticky top-0 z-20 flex h-14 items-center gap-2 border-b px-3 backdrop-blur sm:gap-3 sm:px-4">
        <button
          class="btn btn-text btn-sm btn-square lg:hidden"
          :aria-label="$t('Open menu')"
          aria-controls="app-sidebar"
          :aria-expanded="drawerOpen"
          @click="drawerOpen = true"
        >
          <Menu class="size-5" :stroke-width="1.5" />
        </button>
        <h1 class="min-w-0 truncate text-sm font-medium">{{ title }}</h1>
        <label
          v-if="clusterFilter?.options.length"
          class="hidden items-center gap-1.5 sm:flex"
          :class="{ 'opacity-60': !clusterScoped }"
          :title="clusterScoped ? undefined : $t('No effect on this screen')"
        >
          <Boxes class="text-base-content/60 size-4 shrink-0" :stroke-width="1.5" aria-hidden="true" />
          <span class="sr-only">{{ $t('Cluster') }}</span>
          <select
            class="select select-sm w-auto max-w-44"
            :value="clusterFilter.selected ?? ''"
            :aria-describedby="clusterScoped ? undefined : 'cluster-no-effect'"
            @change="selectCluster"
          >
            <option value="">{{ $t('All clusters') }}</option>
            <option v-for="cluster in clusterFilter.options" :key="cluster.id" :value="cluster.id">{{ cluster.name }}</option>
          </select>
          <span v-if="!clusterScoped" id="cluster-no-effect" class="sr-only">{{ $t('No effect on this screen') }}</span>
        </label>
        <div class="ml-auto flex shrink-0 items-center gap-1">
          <Link
            v-if="health"
            href="/topology"
            class="hover:bg-base-300/60 mr-1 flex h-8 items-center gap-2 rounded-lg px-2 text-xs"
            :aria-label="`${$t('Cluster health')}: ${healthLabel}`"
            :title="healthLabel"
          >
            <span class="relative flex size-2.5" aria-hidden="true">
              <span v-if="level !== 'unknown'" class="absolute inline-flex size-full rounded-full opacity-60 motion-safe:animate-ping" :class="levelDot[level]" />
              <span class="relative inline-flex size-2.5 rounded-full" :class="levelDot[level]" />
            </span>
            <span class="hidden font-mono lg:inline">{{ health.online }}/{{ health.total }}</span>
            <span class="text-base-content/60 hidden xl:inline">{{ $t('nodes online') }}</span>
          </Link>
          <button
            type="button"
            class="border-base-300 bg-base-100 text-base-content/60 hover:border-base-content/30 hidden h-8 w-56 items-center gap-2 rounded-lg border px-2.5 text-left text-sm md:flex xl:w-72"
            :aria-label="$t('Open command palette')"
            aria-haspopup="dialog"
            @click="paletteOpen = true"
          >
            <Search class="size-4 shrink-0" :stroke-width="1.5" />
            <span class="flex-1 truncate">{{ $t('Search or jump to…') }}</span>
            <kbd class="kbd kbd-sm">{{ isMac ? '⌘K' : 'Ctrl K' }}</kbd>
          </button>
          <button
            type="button"
            class="btn btn-text btn-sm btn-square md:hidden"
            :aria-label="$t('Open command palette')"
            aria-haspopup="dialog"
            @click="paletteOpen = true"
          >
            <Search class="size-4" :stroke-width="1.5" />
          </button>
          <Link
            v-if="page.props.openIncidents !== null"
            href="/incidents"
            class="btn btn-text btn-sm btn-square relative"
            :aria-label="$t(':count open incidents', { count: String(openIncidents) })"
          >
            <Siren class="size-4" :stroke-width="1.5" />
            <span v-if="openIncidents" class="bg-error text-error-content absolute -right-0.5 -top-0.5 min-w-4 rounded-full px-1 font-mono text-[10px] leading-4">
              {{ openIncidents > 99 ? '99+' : openIncidents }}
            </span>
          </Link>
          <NotificationBell v-if="user" />
          <button
            v-if="page.props.support?.issue_tracker"
            type="button"
            class="btn btn-text btn-sm btn-square"
            :aria-label="$t('Report a problem')"
            :title="$t('Report a problem')"
            aria-haspopup="dialog"
            @click="bugOpen = true"
          >
            <Bug class="size-4" :stroke-width="1.5" />
          </button>
          <button class="btn btn-text btn-sm btn-square" :aria-label="$t('Toggle theme')" @click="toggle">
            <Sun v-if="isDark" class="size-4" :stroke-width="1.5" />
            <Moon v-else class="size-4" :stroke-width="1.5" />
          </button>
          <div ref="userMenu" class="relative">
            <button
              type="button"
              class="btn btn-text btn-sm gap-2 max-sm:btn-square"
              :aria-label="user?.name"
              aria-haspopup="menu"
              :aria-expanded="userMenuOpen"
              aria-controls="user-menu"
              @click="userMenuOpen = !userMenuOpen"
            >
              <UserRound class="size-4" :stroke-width="1.5" />
              <span class="hidden sm:inline">{{ user?.name }}</span>
              <ChevronDown class="hidden size-3.5 sm:inline" :stroke-width="1.5" />
            </button>
            <ul
              v-if="userMenuOpen"
              id="user-menu"
              role="menu"
              class="bg-base-100 border-base-300 absolute right-0 top-10 z-50 min-w-48 rounded-[13px] border p-1 shadow-lg"
              @click="userMenuOpen = false"
            >
              <li role="none" class="text-base-content/60 truncate px-3 py-1.5 text-xs">{{ user?.email }}</li>
              <li role="none">
                <Link href="/profile" role="menuitem" class="hover:bg-base-200 flex items-center gap-2 rounded-lg px-3 py-1.5 text-sm">
                  <UserRound class="size-4" :stroke-width="1.5" /> {{ $t('My profile') }}
                </Link>
              </li>
              <li role="none">
                <Link href="/logout" method="post" as="button" role="menuitem" class="hover:bg-base-200 flex w-full items-center gap-2 rounded-lg px-3 py-1.5 text-sm">
                  <LogOut class="size-4" :stroke-width="1.5" /> {{ $t('Log out') }}
                </Link>
              </li>
            </ul>
          </div>
        </div>
      </header>

      <main class="mx-auto w-full min-w-0 max-w-7xl flex-1 p-3 sm:p-4 lg:p-6">
        <slot />
      </main>
    </div>

    <CommandPalette v-model:open="paletteOpen" @help="helpOpen = true" />
    <ShortcutHelp v-model:open="helpOpen" />
    <BugReportDialog v-if="page.props.support?.issue_tracker" v-model:open="bugOpen" />

    <div v-if="flash" class="fixed inset-x-3 bottom-4 z-50 sm:left-auto sm:right-4" :role="flash.error ? 'alert' : 'status'">
      <div class="alert alert-soft shadow-sm" :class="flash.error ? 'alert-error' : 'alert-success'">{{ flash.message }}</div>
    </div>
  </div>
</template>
