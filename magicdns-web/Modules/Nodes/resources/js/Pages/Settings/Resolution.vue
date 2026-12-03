<script setup lang="ts">
import { Head, Link, useForm } from '@inertiajs/vue3';
import { Eraser, Plus, Trash2 } from 'lucide-vue-next';
import { computed, onMounted, ref, watch } from 'vue';
import FormField from '@/Components/FormField.vue';
import NodeScopeSelect from '@/Components/NodeScopeSelect.vue';
import SettingsTabs from '@/Components/SettingsTabs.vue';
import { fetchNodeSection, fromLines, nodeSection, toLines } from '@/composables/nodeConfig';
import AppLayout from '@/Layouts/AppLayout.vue';

/**
 * Settings › Resolution & cache (M-CFG-RES): the `recursion` and `edns` node-config sections (C6) at the chosen scope,
 * loaded here because the page has no props; each section is sent whole through `PUT /settings/node-config/{section}`.
 */
type RecursionConfig = {
    enabled: boolean; allow: string[]; mode: string; upstreams: { target: string; spki_pin: string }[]; strict_tls: boolean;
    cache_entries: number; cache_max_mb: number; cache_min_ttl: number; cache_max_ttl: number; negative_ttl_max: number; serve_stale: boolean; serve_stale_secs: number;
    prefetch: boolean; prefetch_percent: number; dnssec_validation: boolean; negative_trust_anchors: string[]; qname_minimization: boolean;
    aggressive_nsec: boolean; case_randomization: boolean; max_inflight_per_client: number; dns64_prefix: string; rebinding_protection: boolean;
    address_family: string;
};
type EdnsConfig = { udp_payload_size: number; nsid: string; cookies: boolean; extended_errors: boolean; client_subnet: boolean };

const options = { preserveScroll: true };
const scope = ref('global');
const scopeBar = ref<InstanceType<typeof NodeScopeSelect> | null>(null);
const state = ref<'loading' | 'error' | 'ready'>('loading');
const set = ref({ recursion: false, edns: false });
const recursion = useForm({ scope: 'global', config: nodeSection<RecursionConfig>('recursion', null) });
const edns = useForm({ scope: 'global', config: nodeSection<EdnsConfig>('edns', null) });
const allow = ref('');

const load = async () => {
    state.value = 'loading';
    try {
        const [r, e] = await Promise.all([fetchNodeSection('recursion', scope.value), fetchNodeSection('edns', scope.value)]);
        set.value = { recursion: r !== null, edns: e !== null };
        recursion.defaults({ scope: scope.value, config: nodeSection<RecursionConfig>('recursion', r) });
        recursion.reset();
        recursion.clearErrors();
        edns.defaults({ scope: scope.value, config: nodeSection<EdnsConfig>('edns', e) });
        edns.reset();
        edns.clearErrors();
        allow.value = toLines(recursion.config.allow);
        state.value = 'ready';
    } catch {
        state.value = 'error';
    }
};
onMounted(load);
watch(scope, load);
const saved = (section: 'recursion' | 'edns') => () => {
    set.value[section] = true;
    void scopeBar.value?.refresh();
};

// The mock's "off / forward / iterative" maps to `enabled` + `mode`.
const modeChoice = computed({
    get: () => (recursion.config.enabled ? recursion.config.mode : 'off'),
    set: (value: string) => {
        recursion.config.enabled = value !== 'off';
        if (value !== 'off') recursion.config.mode = value;
    },
});
const modes = [
    { value: 'off', label: 'Off (authoritative only)' },
    { value: 'recursive', label: 'Iterative from the root' },
    { value: 'forward_first', label: 'Forward, iterate on failure' },
    { value: 'forward_only', label: 'Forward only' },
];

const saveRecursion = () =>
    recursion
        .transform((d) => ({ ...d, config: { ...d.config, allow: fromLines(allow.value), upstreams: d.config.upstreams.filter((u) => u.target.trim()) } }))
        .put('/settings/node-config/recursion', { ...options, onSuccess: saved('recursion') });
const saveEdns = () => edns.put('/settings/node-config/edns', { ...options, onSuccess: saved('edns') });

// "Limpar cache" (optional domain) on every node of the scope, through the node command path.
const flush = useForm({ scope: 'global', domain: '' });
const flushCache = () =>
    flush.transform((d) => ({ scope: scope.value, domain: d.domain.trim() || null })).post('/settings/resolution/cache/flush', { ...options, onSuccess: () => flush.reset() });
const err = (form: { errors: object }, field: string) =>
    Object.entries(form.errors as Record<string, string | undefined>).find(([key]) => key === `config.${field}` || key.startsWith(`config.${field}.`))?.[1];

const cacheNumbers: { key: 'cache_entries' | 'cache_max_mb' | 'cache_min_ttl' | 'cache_max_ttl' | 'negative_ttl_max'; label: string }[] = [
    { key: 'cache_entries', label: 'Maximum entries' },
    { key: 'cache_max_mb', label: 'Maximum size (MiB, 0 = entries only)' },
    { key: 'cache_min_ttl', label: 'Minimum TTL (seconds)' },
    { key: 'cache_max_ttl', label: 'Maximum TTL (seconds)' },
    { key: 'negative_ttl_max', label: 'Maximum negative TTL (seconds)' },
];
const recursionSwitches: { key: 'qname_minimization' | 'aggressive_nsec' | 'case_randomization' | 'rebinding_protection'; label: string }[] = [
    { key: 'qname_minimization', label: 'QNAME minimization' },
    { key: 'aggressive_nsec', label: 'Aggressive NSEC (RFC 8198)' },
    { key: 'case_randomization', label: '0x20 case randomization' },
    { key: 'rebinding_protection', label: 'DNS rebinding protection' },
];
const ednsSwitches: { key: 'cookies' | 'extended_errors' | 'client_subnet'; label: string }[] = [
    { key: 'cookies', label: 'DNS cookies (RFC 7873)' },
    { key: 'extended_errors', label: 'Extended DNS errors (EDE)' },
    { key: 'client_subnet', label: 'Client subnet (ECS)' },
];
const notSet = computed(() =>
    scope.value === 'global'
        ? 'Not set globally: nodes use their local file. Saving applies these values to every magic-dnsd node.'
        : 'Not set at this scope: the wider scope (or the local file) applies. Saving overrides it here.',
);
</script>

<template>
  <Head :title="$t('Resolution & cache')" />
  <AppLayout :title="$t('Settings')">
    <SettingsTabs />
    <NodeScopeSelect ref="scopeBar" v-model="scope" :sections="['recursion', 'edns']" :overridden="set.recursion || set.edns" @reset="load" />

    <div v-if="state === 'loading'" class="grid gap-4 xl:grid-cols-2" aria-busy="true">
      <div v-for="i in 4" :key="i" class="card border-base-300 h-56 animate-pulse border" />
    </div>
    <div v-else-if="state === 'error'" class="alert alert-soft alert-error flex items-center gap-2" role="alert">
      {{ $t('Could not load the resolver configuration.') }}
      <button type="button" class="btn btn-sm ml-auto" @click="load">{{ $t('Try again') }}</button>
    </div>

    <div v-else class="space-y-4">
      <form class="grid gap-4 xl:grid-cols-2" @submit.prevent="saveRecursion">
        <section class="card border-base-300 border" aria-labelledby="res-recursion">
          <div class="card-body gap-3">
            <h2 id="res-recursion" class="card-title text-base">{{ $t('Recursion') }}</h2>
            <p v-if="!set.recursion" class="text-base-content/60 text-xs">{{ $t(notSet) }}</p>
            <FormField id="res-mode" :label="$t('Mode')" :error="err(recursion, 'mode')">
              <select id="res-mode" v-model="modeChoice" class="select w-full">
                <option v-for="m in modes" :key="m.value" :value="m.value">{{ $t(m.label) }}</option>
              </select>
            </FormField>
            <FormField id="res-allow" :label="$t('Allowed clients (CIDR or acl:<name>, one per line)')" :error="err(recursion, 'allow')">
              <textarea id="res-allow" v-model="allow" rows="3" class="textarea w-full font-mono text-sm" spellcheck="false" />
            </FormField>
            <div class="grid gap-3 sm:grid-cols-2">
              <FormField id="res-family" :label="$t('Root hints')" :error="err(recursion, 'address_family')">
                <select id="res-family" v-model="recursion.config.address_family" class="select w-full">
                  <option value="auto">{{ $t('IPv4 and IPv6') }}</option>
                  <option value="ipv4">{{ $t('IPv4 only') }}</option>
                  <option value="ipv6">{{ $t('IPv6 only') }}</option>
                </select>
              </FormField>
              <FormField id="res-inflight" :label="$t('Concurrent queries per client')" :error="err(recursion, 'max_inflight_per_client')">
                <input id="res-inflight" v-model.number="recursion.config.max_inflight_per_client" type="number" min="0" class="input w-full font-mono" required />
              </FormField>
            </div>
            <label v-for="s in recursionSwitches" :key="s.key" class="flex cursor-pointer items-center justify-between gap-2 text-sm">
              {{ $t(s.label) }} <input v-model="recursion.config[s.key]" type="checkbox" class="switch switch-primary switch-sm" />
            </label>
            <FormField id="res-dns64" :label="$t('DNS64 prefix (IPv6 /96, empty = off)')" :error="err(recursion, 'dns64_prefix')">
              <input id="res-dns64" v-model="recursion.config.dns64_prefix" class="input w-full font-mono" placeholder="64:ff9b::/96" />
            </FormField>
          </div>
        </section>

        <section class="card border-base-300 border" aria-labelledby="res-cache">
          <div class="card-body gap-3">
            <h2 id="res-cache" class="card-title text-base">{{ $t('Cache') }}</h2>
            <div class="grid gap-3 sm:grid-cols-2">
              <FormField v-for="f in cacheNumbers" :id="`res-${f.key}`" :key="f.key" :label="$t(f.label)" :error="err(recursion, f.key)">
                <input :id="`res-${f.key}`" v-model.number="recursion.config[f.key]" type="number" min="0" class="input w-full font-mono" required />
              </FormField>
            </div>
            <div class="flex flex-wrap items-end gap-3">
              <label class="flex cursor-pointer items-center gap-2 text-sm">
                <input v-model="recursion.config.serve_stale" type="checkbox" class="switch switch-primary switch-sm" /> {{ $t('Serve stale') }}
              </label>
              <FormField id="res-stale" class="max-w-40" :label="$t('For up to (seconds)')" :error="err(recursion, 'serve_stale_secs')">
                <input id="res-stale" v-model.number="recursion.config.serve_stale_secs" type="number" min="0" class="input w-full font-mono" :disabled="!recursion.config.serve_stale" required />
              </FormField>
            </div>
            <div class="flex flex-wrap items-end gap-3">
              <label class="flex cursor-pointer items-center gap-2 text-sm">
                <input v-model="recursion.config.prefetch" type="checkbox" class="switch switch-primary switch-sm" /> {{ $t('Prefetch') }}
              </label>
              <FormField id="res-prefetch" class="max-w-40" :label="$t('At % of the TTL')" :error="err(recursion, 'prefetch_percent')">
                <input id="res-prefetch" v-model.number="recursion.config.prefetch_percent" type="number" min="50" max="99" class="input w-full font-mono" :disabled="!recursion.config.prefetch" required />
              </FormField>
            </div>
            <div class="border-base-300 flex flex-wrap items-end gap-2 border-t pt-3">
              <FormField id="res-flush" class="min-w-48 flex-1" :label="$t('Flush the cache (domain optional)')" :error="flush.errors.domain">
                <input id="res-flush" v-model="flush.domain" class="input w-full font-mono" maxlength="255" placeholder="example.com" @keydown.enter.prevent="flushCache" />
              </FormField>
              <button type="button" class="btn btn-soft btn-sm" :disabled="flush.processing" @click="flushCache">
                <Eraser class="size-4" :stroke-width="1.5" /> {{ $t('Flush cache') }}
              </button>
            </div>
          </div>
        </section>

        <section class="card border-base-300 border xl:col-span-2" aria-labelledby="res-upstreams">
          <div class="card-body gap-3">
            <div class="flex items-center gap-2">
              <h2 id="res-upstreams" class="card-title text-base">{{ $t('Upstreams') }}</h2>
              <button type="button" class="btn btn-text btn-sm ml-auto" @click="recursion.config.upstreams.push({ target: '', spki_pin: '' })">
                <Plus class="size-4" :stroke-width="1.5" /> {{ $t('Add') }}
              </button>
            </div>
            <p class="text-base-content/60 text-xs">{{ $t('Used by the forward modes. Use tls://, https://, quic:// or h3:// for encrypted upstreams; a SPKI pin (base64 SHA-256) fixes the key.') }}</p>
            <div v-for="(u, i) in recursion.config.upstreams" :key="i" class="flex flex-wrap items-start gap-2">
              <div class="min-w-56 flex-1">
                <input v-model="u.target" class="input w-full font-mono" :aria-label="$t('Upstream :n', { n: String(i + 1) })" placeholder="tls://192.0.2.53@dns.example.net" />
                <p v-if="err(recursion, `upstreams.${i}.target`)" class="text-error mt-1 text-xs" role="alert">{{ err(recursion, `upstreams.${i}.target`) }}</p>
              </div>
              <div class="min-w-56 flex-1">
                <input v-model="u.spki_pin" class="input w-full font-mono" :aria-label="$t('SPKI pin of upstream :n', { n: String(i + 1) })" :placeholder="$t('SPKI pin (optional)')" />
                <p v-if="err(recursion, `upstreams.${i}.spki_pin`)" class="text-error mt-1 text-xs" role="alert">{{ err(recursion, `upstreams.${i}.spki_pin`) }}</p>
              </div>
              <button type="button" class="btn btn-text btn-square text-error" :aria-label="$t('Remove upstream :n', { n: String(i + 1) })" @click="recursion.config.upstreams.splice(i, 1)">
                <Trash2 class="size-4" :stroke-width="1.5" />
              </button>
            </div>
            <p v-if="!recursion.config.upstreams.length" class="text-base-content/60 text-sm">{{ $t('No upstreams: forward modes need at least one.') }}</p>
            <label class="flex w-fit cursor-pointer items-center gap-2 text-sm">
              <input v-model="recursion.config.strict_tls" type="checkbox" class="checkbox checkbox-sm" /> {{ $t('Strict mode (never fall back to plain DNS)') }}
            </label>
            <div class="flex flex-wrap items-center gap-3 border-base-300 border-t pt-3 text-sm">
              <Link href="/zones?type=forward" class="link link-hover">{{ $t('Conditional forwarding (forward zones)') }}</Link>
              <Link href="/views" class="link link-hover">{{ $t('Views') }}</Link>
              <button type="submit" class="btn btn-primary btn-sm ml-auto" :disabled="recursion.processing">{{ $t('Save') }}</button>
            </div>
          </div>
        </section>
      </form>

      <form class="card border-base-300 border" aria-labelledby="res-edns" @submit.prevent="saveEdns">
        <div class="card-body gap-3">
          <h2 id="res-edns" class="card-title text-base">EDNS</h2>
          <p v-if="!set.edns" class="text-base-content/60 text-xs">{{ $t(notSet) }}</p>
          <div class="grid gap-3 sm:grid-cols-2">
            <FormField id="edns-size" :label="$t('UDP buffer size (bytes)')" :error="err(edns, 'udp_payload_size')">
              <input id="edns-size" v-model.number="edns.config.udp_payload_size" type="number" min="512" max="4096" class="input w-full font-mono" required />
            </FormField>
            <FormField id="edns-nsid" :label="$t('NSID (empty = off)')" :error="err(edns, 'nsid')">
              <input id="edns-nsid" v-model="edns.config.nsid" class="input w-full font-mono" maxlength="128" />
            </FormField>
          </div>
          <div class="flex flex-wrap gap-x-6 gap-y-2">
            <label v-for="s in ednsSwitches" :key="s.key" class="flex cursor-pointer items-center gap-2 text-sm">
              <input v-model="edns.config[s.key]" type="checkbox" class="switch switch-primary switch-sm" /> {{ $t(s.label) }}
            </label>
          </div>
          <div class="flex justify-end"><button type="submit" class="btn btn-primary btn-sm" :disabled="edns.processing">{{ $t('Save') }}</button></div>
        </div>
      </form>
    </div>
  </AppLayout>
</template>
