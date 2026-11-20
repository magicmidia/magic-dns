<script setup lang="ts">
import { Link, router, usePage } from '@inertiajs/vue3';
import { onKeyStroke, useMediaQuery } from '@vueuse/core';
import { Bell, LogOut, Menu, Moon, Search, Sun, UserRound, X } from 'lucide-vue-next';
import { computed, ref, watch } from 'vue';
import AppLogo from '@/Components/AppLogo.vue';
import CommandPalette from '@/Components/CommandPalette.vue';
import ShortcutHelp from '@/Components/ShortcutHelp.vue';
import { useAuth } from '@/composables/useAuth';
import { useGlobalShortcuts } from '@/composables/useGlobalShortcuts';
import { useNavigation } from '@/composables/useNavigation';
import { useTheme } from '@/composables/useTheme';
import type { SharedProps } from '@/types';

defineProps<{ title?: string }>();

const page = usePage<SharedProps>();
const { user } = useAuth();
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
onKeyStroke('Escape', () => (drawerOpen.value = false));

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
      id="app-sidebar"
      class="bg-base-100 border-base-300 fixed inset-y-0 left-0 z-40 flex w-64 max-w-[85vw] flex-col border-r transition-transform lg:static lg:translate-x-0"
      :class="drawerOpen ? 'translate-x-0' : '-translate-x-full'"
      :inert="!isDesktop && !drawerOpen"
      :aria-label="$t('Main navigation')"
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
            :aria-current="isActive(item.href) ? 'page' : undefined"
          >
            <component :is="item.icon" class="size-4" :stroke-width="1.5" />
            {{ $t(item.label) }}
            <span
              v-if="item.badge"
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
        <div class="ml-auto flex shrink-0 items-center gap-1">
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
            <Bell class="size-4" :stroke-width="1.5" />
            <span v-if="openIncidents" class="bg-error text-error-content absolute -right-0.5 -top-0.5 min-w-4 rounded-full px-1 font-mono text-[10px] leading-4">
              {{ openIncidents > 99 ? '99+' : openIncidents }}
            </span>
          </Link>
          <button class="btn btn-text btn-sm btn-square" :aria-label="$t('Toggle theme')" @click="toggle">
            <Sun v-if="isDark" class="size-4" :stroke-width="1.5" />
            <Moon v-else class="size-4" :stroke-width="1.5" />
          </button>
          <Link href="/profile" class="btn btn-text btn-sm gap-2 max-sm:btn-square" :aria-label="user?.name">
            <UserRound class="size-4" :stroke-width="1.5" />
            <span class="hidden sm:inline">{{ user?.name }}</span>
          </Link>
          <Link href="/logout" method="post" as="button" class="btn btn-text btn-sm btn-square" :aria-label="$t('Log out')">
            <LogOut class="size-4" :stroke-width="1.5" />
          </Link>
        </div>
      </header>

      <main class="mx-auto w-full min-w-0 max-w-7xl flex-1 p-3 sm:p-4 lg:p-6">
        <slot />
      </main>
    </div>

    <CommandPalette v-model:open="paletteOpen" @help="helpOpen = true" />
    <ShortcutHelp v-model:open="helpOpen" />

    <div v-if="flash" class="fixed inset-x-3 bottom-4 z-50 sm:left-auto sm:right-4" role="status">
      <div class="alert alert-soft alert-success shadow-sm">{{ flash }}</div>
    </div>
  </div>
</template>
