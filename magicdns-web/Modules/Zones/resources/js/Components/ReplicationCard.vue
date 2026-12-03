<script setup lang="ts">
import { Link, router } from '@inertiajs/vue3';
import { RefreshCw, Share2 } from 'lucide-vue-next';

/**
 * "Replicação" side card of the zone page (docs/16 M-REG): target nodes on the published serial, the last NOTIFY
 * (zone_transfers, B12) and "Sincronizar agora" (resync of the servers the user manages, as on Replications).
 */
export interface Replication {
    synced: number;
    total: number;
    lagging: string[];
    last_notify: { peer: string | null; status: string; to_serial: number | null; created_at: string } | null;
    /** nodes.manage: "Sincronizar agora" (POST /replications/sync). */
    can_sync: boolean;
}

defineProps<{ replication: Replication }>();
const syncNow = () => router.post('/replications/sync', {}, { preserveScroll: true });
</script>

<template>
  <div class="card border-base-300 border">
    <div class="card-body gap-2 text-sm">
      <div class="flex items-center justify-between">
        <h3 class="flex items-center gap-1 font-medium"><Share2 class="size-4" :stroke-width="1.5" /> {{ $t('Replication') }}</h3>
        <button v-if="replication.can_sync" type="button" class="btn btn-text btn-xs" @click="syncNow"><RefreshCw class="size-3.5" :stroke-width="1.5" /> {{ $t('Sync now') }}</button>
      </div>
      <dl class="space-y-2">
        <div>
          <dt class="text-base-content/60 text-xs">{{ $t('Servers in sync') }}</dt>
          <dd>
            <span class="font-mono" :class="{ 'text-warning': replication.synced < replication.total }">{{ replication.synced }}/{{ replication.total }}</span>
            <span v-if="replication.lagging.length" class="text-base-content/60 block break-all font-mono text-xs">{{ $t('Behind') }}: {{ replication.lagging.join(', ') }}</span>
          </dd>
        </div>
        <div>
          <dt class="text-base-content/60 text-xs">{{ $t('Last NOTIFY') }}</dt>
          <dd v-if="replication.last_notify">
            <span class="font-mono text-xs">{{ replication.last_notify.peer ?? '—' }}</span>
            · <span :class="{ 'text-error': replication.last_notify.status !== 'ok' }">{{ replication.last_notify.status }}</span>
            · {{ new Date(replication.last_notify.created_at).toLocaleString() }}
          </dd>
          <dd v-else class="text-base-content/60">—</dd>
        </div>
      </dl>
      <Link href="/replications" class="link link-hover w-fit text-xs">{{ $t('Replications') }}</Link>
    </div>
  </div>
</template>
