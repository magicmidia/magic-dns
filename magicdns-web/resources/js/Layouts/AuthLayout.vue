<script setup lang="ts">
import AppLogo from '@/Components/AppLogo.vue';
import '@/composables/useTheme';

defineProps<{ title: string; description?: string }>();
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
    </div>
  </main>
</template>
