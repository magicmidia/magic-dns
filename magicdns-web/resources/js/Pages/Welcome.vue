<script setup lang="ts">
import { Head } from '@inertiajs/vue3';
import { Globe } from 'lucide-vue-next';

defineProps<{ version: string }>();
</script>

<template>
  <Head :title="$t('Control Plane')" />
  <main class="bg-base-200 flex min-h-screen items-center justify-center p-4">
    <div class="card w-full max-w-md border border-base-300">
      <div class="card-body gap-3">
        <div class="flex items-center gap-2">
          <Globe class="text-primary size-6" :stroke-width="1.5" />
          <h1 class="card-title">MagicDNS</h1>
          <span class="badge badge-soft badge-accent font-mono">v{{ version }}</span>
        </div>
        <p class="text-base-content/70">{{ $t('Control Plane under construction.') }}</p>
      </div>
    </div>
  </main>
</template>
