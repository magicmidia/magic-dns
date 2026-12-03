<script setup lang="ts">
import { router } from '@inertiajs/vue3';
import { trans } from 'laravel-vue-i18n';
import { Layers, RotateCcw } from 'lucide-vue-next';
import { computed, onMounted, ref } from 'vue';
import { scopeStates, type ScopeNode } from '@/composables/nodeConfig';

/**
 * Scope selector of the node-config settings pages (docs/16 §6.3 "seletor de escopo", C6): global, a cluster or one
 * magic-dnsd node, with how many of the reached nodes run the latest configuration (Aplicada / Pendente / local).
 * `overridden` = the page has a section set at the chosen cluster/node scope: offers removing those `sections`
 * (they then inherit the wider scope again) and emits `reset`.
 */
const scope = defineModel<string>({ required: true });
const props = defineProps<{ sections: string[]; overridden?: boolean }>();
const emit = defineEmits<{ reset: [] }>();

const clusters = ref<{ id: string; name: string }[]>([]);
const nodes = ref<ScopeNode[]>([]);
const refresh = async () => {
    try {
        const response = await fetch('/settings/node-config', { headers: { Accept: 'application/json' }, credentials: 'same-origin' });
        if (!response.ok) return;
        const data = ((await response.json()) as { data: { clusters: typeof clusters.value; nodes: ScopeNode[] } }).data;
        clusters.value = data.clusters;
        nodes.value = data.nodes;
    } catch {
        // The selector stays on "Global" only; saving still works.
    }
};
onMounted(refresh);
defineExpose({ refresh });

const counts = computed(() => scopeStates(nodes.value, scope.value));
const badges = computed(() =>
    [
        { state: 'applied', label: 'Applied', tone: 'badge-success' },
        { state: 'pending', label: 'Pending', tone: 'badge-warning' },
        { state: 'local', label: 'Local file', tone: '' },
    ].filter((b) => counts.value[b.state]),
);

const resetting = ref(false);
const resetScope = () => {
    if (!confirm(trans('Remove the settings of this page at this scope? The nodes inherit the wider scope again.'))) return;
    resetting.value = true;
    const queue = [...props.sections];
    const next = () => {
        const section = queue.shift();
        if (!section) {
            resetting.value = false;
            emit('reset');
            void refresh();
            return;
        }
        router.delete(`/settings/node-config/${section}?scope=${encodeURIComponent(scope.value)}`, {
            preserveScroll: true,
            preserveState: true,
            onSuccess: next,
            onError: () => (resetting.value = false),
        });
    };
    next();
};
</script>

<template>
  <div class="card border-base-300 mb-4 border">
    <div class="card-body flex-row flex-wrap items-center gap-3 p-3">
      <Layers class="text-base-content/60 size-4" :stroke-width="1.5" aria-hidden="true" />
      <label for="node-scope" class="text-sm font-medium">{{ $t('Scope') }}</label>
      <select id="node-scope" v-model="scope" class="select select-sm w-auto min-w-56">
        <option value="global">{{ $t('Global (every magic-dnsd node)') }}</option>
        <optgroup v-if="clusters.length" :label="$t('Clusters')">
          <option v-for="c in clusters" :key="c.id" :value="`cluster:${c.id}`">{{ c.name }}</option>
        </optgroup>
        <optgroup v-if="nodes.length" :label="$t('Servers')">
          <option v-for="n in nodes" :key="n.id" :value="`node:${n.id}`">{{ n.name }}</option>
        </optgroup>
      </select>
      <span class="flex flex-wrap items-center gap-1.5" role="status">
        <span v-for="b in badges" :key="b.state" class="badge badge-soft badge-sm" :class="b.tone">{{ $t(b.label) }} · {{ counts[b.state] }}</span>
        <span v-if="!badges.length" class="text-base-content/60 text-xs">{{ $t('No magic-dnsd node in this scope.') }}</span>
      </span>
      <button v-if="scope !== 'global' && overridden" type="button" class="btn btn-text btn-sm ml-auto" :disabled="resetting" @click="resetScope">
        <RotateCcw class="size-4" :stroke-width="1.5" /> {{ $t('Inherit from the wider scope') }}
      </button>
    </div>
  </div>
</template>
