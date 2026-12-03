<script setup lang="ts">
import { router, useForm } from '@inertiajs/vue3';
import { useClipboard, useIntervalFn } from '@vueuse/core';
import { Copy } from 'lucide-vue-next';
import { computed, ref, watch } from 'vue';
import FormField from '@/Components/FormField.vue';

/** Flash `registration` of POST /nodes/tokens: the token is shown once, inside `install_command` (C19). */
interface Registration {
    token: string;
    install_command: string;
    expires_at: string;
}

/**
 * magic-dnsd registration (D7, M-SRV): token form → install command with an active wait → "registered". Shared by the
 * Topology token dialog and the server form; the page must expose its node list as the `nodes` prop (reloaded here).
 */
const props = defineProps<{
    /** Current nodes of the page; a new one online after the token means the daemon registered. */
    nodes: { id: string; name: string; status: string }[];
    /** Clusters the user may register nodes into. */
    clusters: { id: string; name: string }[];
    canRegisterUnassigned: boolean;
    /** False once the surrounding dialog closed: stops the wait. */
    active: boolean;
    /** Inside the server form: no heading (the form has its own). */
    embedded?: boolean;
}>();
const emit = defineEmits<{ close: []; open: [id: string] }>();

// Team members without the global permission must pick one of their clusters.
const defaultCluster = () => (props.canRegisterUnassigned ? '' : (props.clusters[0]?.id ?? ''));
const tokenForm = useForm({ name: '', cluster_id: defaultCluster() });
const registration = ref<Registration | null>(null);
const { copy, copied } = useClipboard();
const formatTime = (iso: string | null) => (iso ? new Date(iso).toLocaleString() : '—');

const reset = (name = '', clusterId = '') => {
    tokenForm.reset();
    tokenForm.clearErrors();
    tokenForm.name = name;
    tokenForm.cluster_id = clusterId || defaultCluster();
    registration.value = null;
};
defineExpose({ reset });

const issueToken = () =>
    tokenForm
        .transform((data) => ({ name: data.name || null, cluster_id: data.cluster_id || null }))
        .post('/nodes/tokens', {
            preserveScroll: true,
            preserveState: true,
            onFlash: (flash) => (registration.value = (flash.registration as Registration | undefined) ?? null),
        });

// Active wait: after issuing the token, reload the nodes every 3 s until a new node shows up online.
const knownNodes = ref(new Set<string>());
const registered = computed(() =>
    registration.value ? (props.nodes.find((n) => !knownNodes.value.has(n.id) && n.status === 'online') ?? null) : null,
);
const remaining = ref(0);
const { pause: stopWaiting, resume: startWaiting } = useIntervalFn(
    () => {
        if (!registration.value) return stopWaiting();
        remaining.value = Math.max(0, Math.round((Date.parse(registration.value.expires_at) - Date.now()) / 1000));
        if (registered.value || remaining.value === 0 || !props.active) return stopWaiting();
        if (remaining.value % 3 === 0) router.reload({ only: ['nodes'] });
    },
    1000,
    { immediate: false },
);
watch(registration, (value) => {
    if (!value) return;
    knownNodes.value = new Set(props.nodes.map((n) => n.id));
    remaining.value = Math.max(0, Math.round((Date.parse(value.expires_at) - Date.now()) / 1000));
    startWaiting();
});
const countdown = computed(() => `${Math.floor(remaining.value / 60)}:${String(remaining.value % 60).padStart(2, '0')}`);
</script>

<template>
  <div v-if="registration && registered" class="space-y-3" role="status">
    <h2 class="flex items-center gap-2 text-lg font-semibold"><span class="bg-success size-2.5 rounded-full" aria-hidden="true" /> {{ $t('Node registered') }}</h2>
    <p class="text-sm">{{ $t(':name is online and receiving its zones.', { name: registered.name }) }}</p>
    <div class="flex justify-end gap-2 pt-2">
      <button type="button" class="btn btn-soft btn-sm" @click="emit('open', registered.id)">{{ $t('Open node') }}</button>
      <button type="button" class="btn btn-primary btn-sm" @click="emit('close')">{{ $t('Done') }}</button>
    </div>
  </div>
  <div v-else-if="registration" class="space-y-3">
    <h2 class="text-lg font-semibold">{{ $t('Install the node') }}</h2>
    <p class="text-base-content/70 text-sm">
      {{ $t('Run on the new node as root. The token is shown only once and expires at :time.', { time: formatTime(registration.expires_at) }) }}
    </p>
    <div class="bg-base-200 flex items-center gap-2 rounded-lg p-2">
      <code class="min-w-0 flex-1 break-all font-mono text-sm">{{ registration.install_command }}</code>
      <button type="button" class="btn btn-text btn-sm btn-square" :aria-label="$t('Copy')" @click="copy(registration.install_command)">
        <Copy class="size-4" :stroke-width="1.5" />
      </button>
    </div>
    <p v-if="copied" class="text-success text-xs" role="status">{{ $t('Copied.') }}</p>
    <p v-if="remaining > 0" class="text-base-content/70 flex items-center gap-2 text-sm" role="status" aria-live="polite">
      <span class="loading loading-spinner loading-xs" aria-hidden="true" />
      {{ $t('Waiting for the node to register…') }}
      <span class="text-base-content/60 ml-auto font-mono text-xs" :title="$t('Token expires in')">{{ countdown }}</span>
    </p>
    <p v-else class="text-warning text-sm" role="alert">{{ $t('The token expired. Generate a new one.') }}</p>
    <div class="flex justify-end pt-2">
      <button type="button" class="btn btn-primary btn-sm" @click="emit('close')">{{ $t('Close') }}</button>
    </div>
  </div>
  <form v-else class="space-y-3" @submit.prevent="issueToken">
    <h2 v-if="!embedded" class="text-lg font-semibold">{{ $t('Add node') }}</h2>
    <FormField id="node-name" :label="$t('Node name (optional)')" :error="tokenForm.errors.name">
      <input id="node-name" v-model="tokenForm.name" class="input w-full font-mono" :class="{ 'is-invalid': tokenForm.errors.name }" placeholder="ns1.edge.corp" maxlength="100" />
    </FormField>
    <FormField id="node-cluster" :label="$t('Cluster')" :error="tokenForm.errors.cluster_id">
      <select id="node-cluster" v-model="tokenForm.cluster_id" class="select w-full">
        <option v-if="canRegisterUnassigned" value="">{{ $t('No cluster') }}</option>
        <option v-for="cluster in clusters" :key="cluster.id" :value="cluster.id">{{ cluster.name }}</option>
      </select>
    </FormField>
    <div class="flex justify-end gap-2 pt-2">
      <slot name="back">
        <button type="button" class="btn btn-text btn-sm" @click="emit('close')">{{ $t('Cancel') }}</button>
      </slot>
      <button type="submit" class="btn btn-primary btn-sm" :disabled="tokenForm.processing">{{ $t('Generate token') }}</button>
    </div>
  </form>
</template>
