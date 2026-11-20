<script setup lang="ts">
import { Head, Link } from '@inertiajs/vue3';
import { Network } from 'lucide-vue-next';
import AppLayout from '@/Layouts/AppLayout.vue';
import { useAuth } from '@/composables/useAuth';

const { user, can } = useAuth();
</script>

<template>
  <Head :title="$t('Overview')" />
  <AppLayout :title="$t('Overview')">
    <div class="space-y-4">
      <div>
        <h2 class="text-xl font-semibold">{{ $t('Hello, :name', { name: user?.name ?? '' }) }}</h2>
        <p class="text-base-content/60 text-sm">{{ $t('Cluster metrics will appear here once telemetry is available.') }}</p>
      </div>
      <div class="grid gap-4 sm:grid-cols-2 lg:grid-cols-3">
        <Link v-if="can('zones.view')" href="/zones" class="card border-base-300 hover:border-primary/40 border transition-colors">
          <div class="card-body flex-row items-center gap-3">
            <Network class="text-primary size-6" :stroke-width="1.5" />
            <div>
              <p class="font-medium">{{ $t('Zones & Records') }}</p>
              <p class="text-base-content/60 text-sm">{{ $t('Manage authoritative zones.') }}</p>
            </div>
          </div>
        </Link>
      </div>
    </div>
  </AppLayout>
</template>
