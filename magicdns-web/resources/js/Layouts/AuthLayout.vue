<script setup lang="ts">
import { usePage } from '@inertiajs/vue3';
import { computed } from 'vue';
import AppLogo from '@/Components/AppLogo.vue';
import '@/composables/useTheme';
import type { SharedProps } from '@/types';

defineProps<{ title: string; description?: string }>();

// Instance name, version and environment under the card (Settings › Geral; mock's login footer).
const page = usePage<SharedProps>();
const app = computed(() => page.props.app);
</script>

<template>
  <main class="bg-base-200 text-base-content flex min-h-screen items-center justify-center p-4">
    <div class="w-full max-w-sm">
      <div class="mb-6 flex justify-center"><AppLogo /></div>
      <div class="card border-base-300 border">
        <div class="card-body gap-4">
          <div>
            <h1 class="text-lg font-semibold">{{ title }}</h1>
            <p v-if="description" class="text-base-content/60 text-sm">{{ description }}</p>
          </div>
          <slot />
        </div>
      </div>
      <p v-if="app" class="text-base-content/50 mt-4 text-center text-xs">
        {{ app.organization ?? app.name }} · <span class="font-mono">v{{ app.version }}</span>
        <template v-if="app.environment"> · {{ $t(`setting.environment.${app.environment}`) }}</template>
      </p>
    </div>
  </main>
</template>
