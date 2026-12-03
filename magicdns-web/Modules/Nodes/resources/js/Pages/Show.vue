<script setup lang="ts">
import { Head, Link, router, useForm } from '@inertiajs/vue3';
import { trans } from 'laravel-vue-i18n';
import { Activity, ArrowLeft, Ban, CircleCheck, CircleX, Pencil, Plug, Power, PowerOff, RotateCcw, Trash2, TriangleAlert } from 'lucide-vue-next';
import { computed, ref } from 'vue';
import IsolateNodeDialog from '@/Components/IsolateNodeDialog.vue';
import AppLayout from '@/Layouts/AppLayout.vue';
import NodeProfileFields from '../Components/NodeProfileFields.vue';
import NodeServiceFields from '../Components/NodeServiceFields.vue';
import type { NodeSection } from '@/composables/nodeConfig';
import {
    configFromService, configStateLabels, formatUptime, hasRole, isAuthoritative, profileData, profilePayload, serverRoles, serviceData,
    type Capabilities, type DriverTest, type MonitoringSettings, type NodeAlert, type NodeConfigSummary, type NodeSections, type ServiceProfile,
} from '../driverTypes';

interface ZoneRow { zone_id: string; zone: string; zone_serial: number; synced_serial: number | null; status: string; lag_ms: number | null; synced_at: string | null; warnings: string[] }

const props = defineProps<{
    node: {
        kpis: { qps: number | null; latency_p50_us: number | null; latency_p99_us: number | null; zones: number; availability_30d: number | null; uptime_secs: number | null };
        identification: {
            id: string; name: string; label: string | null; ipv4: string | null; ipv6: string | null; location: string | null; environment: string | null;
            cluster: { id: string; name: string } | null; driver: string; version: string | null;
        };
        role: { role: string; sync_mode: string | null; external: boolean; capabilities: Capabilities; server_roles: string[] | null };
        connection: { status: string; endpoint: string | null; last_heartbeat_at: string | null; isolation: { reason: string | null; isolated_at: string } | null; config: NodeConfigSummary };
        /** Resolved node-config sections (C6); null = not managed by the panel. */
        protocols: NodeSection | null;
        transfer: NodeSection | null;
        forwarding: NodeSection | null;
        /** As declared on the server form (M-SRV); informative on external engines. */
        service: Partial<ServiceProfile> | null;
        /** magic-dnsd: transfer/recursion/listen as stored at the nearest scope (`acl:<name>` intact); the form edits these. */
        raw_sections: NodeSections | null;
        zones: ZoneRow[];
        monitoring: { enabled: boolean; settings: MonitoringSettings; failures: number; checked_at: string | null; last_error: string | null; withdrawn_at: string | null; withdrawn: unknown[] };
        alerts: NodeAlert[];
        filter: { warnings: string[]; sync_warnings: string[] };
    };
    environments: string[];
    tsigKeys: string[];
    can: { manage: boolean };
}>();

const id = computed(() => props.node.identification);
const caps = computed(() => props.node.role.capabilities);
const status = computed(() => props.node.connection.status);
const statusBadge: Record<string, string> = { online: 'badge-success', degraded: 'badge-warning', offline: 'badge-error', isolated: 'badge-neutral', maintenance: 'badge-info' };
const zoneBadge: Record<string, string> = { synced: 'badge-success', pending: 'badge-warning', syncing: 'badge-warning', failed: 'badge-error' };

const formatUs = (us: number | null | undefined) => (us == null ? '—' : us < 1000 ? `${us} µs` : `${(us / 1000).toFixed(1)} ms`);
const formatTime = (iso: string | null) => (iso ? new Date(iso).toLocaleString() : '—');
const formatLag = (ms: number | null) => (ms === null ? '—' : ms < 1000 ? `${ms} ms` : `${(ms / 1000).toFixed(1)} s`);
const filterWarnings = computed(() => [...props.node.filter.warnings, ...props.node.filter.sync_warnings]);
const list = (value: unknown) => (Array.isArray(value) && value.length ? value.join(', ') : null);
const yesNo = (value: unknown) => trans(value ? 'Enabled' : 'Disabled');

const kpis = computed(() => [
    { label: 'QPS', value: props.node.kpis.qps?.toLocaleString() ?? '—' },
    { label: trans('Latency p50 / p99'), value: `${formatUs(props.node.kpis.latency_p50_us)} / ${formatUs(props.node.kpis.latency_p99_us)}` },
    { label: trans('Zones'), value: props.node.kpis.zones.toLocaleString() },
    { label: trans('Availability (30 d)'), value: props.node.kpis.availability_30d === null ? '—' : `${props.node.kpis.availability_30d.toLocaleString()}%` },
    { label: trans('Uptime'), value: formatUptime(props.node.kpis.uptime_secs) },
]);

// Listen section (C6): DNS on 53 is always on; DoT/DoH/DoQ are on when they have listen addresses.
const protocols = computed(() => {
    const p = props.node.protocols;
    if (!p) return null;
    return [
        { label: 'DNS · UDP/TCP 53', value: trans('Enabled') },
        { label: 'DNS over TLS', value: list(p.dot) ?? trans('Disabled') },
        { label: 'DNS over HTTPS', value: list(p.doh) ? `${list(p.doh)} · ${p.doh_path}${p.doh_http3 ? ' · HTTP/3' : ''}` : trans('Disabled') },
        { label: 'DNS over QUIC', value: list(p.doq) ?? trans('Disabled') },
        { label: 'XoT', value: p.xot ? (p.xot_mutual_tls ? 'mTLS' : trans('Enabled')) : trans('Disabled') },
        { label: 'DDR', value: yesNo(p.ddr) },
    ];
});
const declared = computed(() => props.node.role.server_roles ?? []);
const service = computed(() => props.node.service);
const showTransfer = computed(() => (declared.value.length ? isAuthoritative(declared.value) : Boolean(caps.value.zones)));
const showForwarding = computed(() =>
    declared.value.length
        ? declared.value.some((r) => r === 'recursive' || r === 'filter')
        : props.node.forwarding !== null || (!caps.value.zones && Boolean(caps.value.forward_zones)),
);
// External engines: the declared Protocolos step (informative) when the panel does not manage the listen section.
const declaredProtocols = computed(() => {
    const p = service.value?.protocols;
    if (props.node.protocols || !p) return null;
    return [
        { label: 'DNS · UDP/TCP 53', value: yesNo(p.dns) },
        { label: 'DNS over TLS', value: list(p.dot) ?? trans('Disabled') },
        { label: 'DNS over HTTPS', value: list(p.doh) ?? trans('Disabled') },
        { label: 'DNS over QUIC', value: list(p.doq) ?? trans('Disabled') },
    ];
});

// --- Actions (routes shared with Topology / Nodes & Drivers) ---
const options = { preserveScroll: true };
const test = ref<DriverTest | null>(null);
const testing = ref(false);
const runTest = () => {
    testing.value = true;
    router.post(`/nodes/${id.value.id}/driver/test`, {}, {
        ...options,
        onFlash: (flash) => (test.value = (flash.driverTest as DriverTest | undefined) ?? null),
        onFinish: () => (testing.value = false),
    });
};
const post = (url: string) => router.post(url, {}, options);
const endMaintenance = () => router.delete(`/nodes/${id.value.id}/maintenance`, options);
const isolateDialog = ref<InstanceType<typeof IsolateNodeDialog> | null>(null);
const remove = () => {
    if (!confirm(trans('Remove node :name? It must register again with a new token.', { name: id.value.name }))) return;
    // The server answers with the server list.
    router.delete(`/nodes/${id.value.id}`);
};

// --- Edit the server form (identification, role, transfer/resolution, protocols, monitoring) ---
// magic-dnsd: the applied fields are written as node-scope sections (`config`), only the sections the edit changed,
// built from the stored sections (never the resolved ones, which have named ACLs expanded).
const sections = computed<NodeSections | null>(() => props.node.raw_sections);
const initialService = () => serviceData(service.value, sections.value);
const editDialog = ref<HTMLDialogElement | null>(null);
const profile = useForm(profileData());
const editTransfer = computed(() => (profile.server_roles.length ? isAuthoritative(profile.server_roles) : Boolean(caps.value.zones)));
const editResolution = computed(() =>
    profile.server_roles.length ? profile.server_roles.some((r) => r === 'recursive' || r === 'filter') : Boolean(caps.value.forward_zones),
);
const openEdit = () => {
    profile.defaults(profileData(id.value, props.node.monitoring.enabled ? props.node.monitoring.settings : null, props.node.role.server_roles, initialService()));
    profile.reset();
    profile.clearErrors();
    editDialog.value?.showModal();
};
const saveProfile = () => {
    const initial = initialService();
    profile
        .transform((data) => {
            // User decision (docs/06, Onda 12): adding/removing the `recursive` role turns recursion on/off.
            const wasRecursive = (props.node.role.server_roles ?? []).includes('recursive');
            const recursive = data.server_roles.includes('recursive') !== wasRecursive ? !wasRecursive : undefined;
            const config = sections.value ? configFromService(data.service, initial, sections.value, recursive) : {};
            return { ...profilePayload(data), ...(Object.keys(config).length ? { config } : {}) };
        })
        .put(`/nodes/${id.value.id}/profile`, { ...options, onSuccess: () => editDialog.value?.close() });
};
</script>

<template>
  <Head :title="id.label || id.name" />
  <AppLayout :title="$t('Nodes & Drivers')">
    <div class="mb-4 flex flex-wrap items-start gap-3">
      <Link :href="node.role.external ? '/drivers' : '/topology'" class="btn btn-text btn-sm btn-square" :aria-label="$t('Back')"><ArrowLeft class="size-4" :stroke-width="1.5" /></Link>
      <div class="min-w-0 flex-1">
        <h1 class="flex flex-wrap items-center gap-2 text-xl font-semibold">
          <span class="truncate">{{ id.label || id.name }}</span>
          <span class="badge badge-soft badge-sm" :class="statusBadge[status]">{{ $t(`node.${status}`) }}</span>
        </h1>
        <p class="text-base-content/60 font-mono text-sm">{{ id.name }}<template v-if="id.ipv4"> · {{ id.ipv4 }}</template></p>
      </div>
      <div v-if="can.manage" class="flex flex-wrap gap-2">
        <button class="btn btn-soft btn-sm" @click="openEdit"><Pencil class="size-4" :stroke-width="1.5" /> {{ $t('Edit') }}</button>
        <Link v-if="node.role.external" :href="`/drivers?edit=${id.id}`" class="btn btn-soft btn-sm"><Plug class="size-4" :stroke-width="1.5" /> {{ $t('Edit connection') }}</Link>
        <button class="btn btn-soft btn-sm" :disabled="testing" @click="runTest"><Activity class="size-4" :stroke-width="1.5" /> {{ $t('Test connection') }}</button>
        <button v-if="status === 'maintenance'" class="btn btn-soft btn-success btn-sm" @click="endMaintenance"><Power class="size-4" :stroke-width="1.5" /> {{ $t('Enable') }}</button>
        <button v-else-if="['online', 'degraded', 'offline'].includes(status)" class="btn btn-soft btn-sm" :title="$t('Enter maintenance')" @click="post(`/nodes/${id.id}/maintenance`)">
          <PowerOff class="size-4" :stroke-width="1.5" /> {{ $t('Disable') }}
        </button>
        <button v-if="status === 'isolated'" class="btn btn-soft btn-success btn-sm" @click="post(`/nodes/${id.id}/reactivate`)"><RotateCcw class="size-4" :stroke-width="1.5" /> {{ $t('Reactivate') }}</button>
        <button v-else-if="status !== 'maintenance'" class="btn btn-soft btn-error btn-sm" @click="isolateDialog?.open()"><Ban class="size-4" :stroke-width="1.5" /> {{ $t('Isolate node') }}</button>
        <button class="btn btn-error btn-sm" @click="remove"><Trash2 class="size-4" :stroke-width="1.5" /> {{ $t('Remove') }}</button>
      </div>
    </div>

    <div v-if="testing || test" class="alert alert-soft mb-4" :class="testing ? '' : test?.ok ? 'alert-success' : 'alert-error'" role="status">
      <span v-if="testing" class="loading loading-spinner loading-sm" />
      <CircleCheck v-else-if="test?.ok" class="size-5" :stroke-width="1.5" />
      <CircleX v-else class="size-5" :stroke-width="1.5" />
      <p class="text-sm">
        <template v-if="testing">{{ $t('Testing connection…') }}</template>
        <template v-else-if="test">{{ test.message }}<span v-if="test.latency_ms !== null" class="font-mono"> · {{ test.latency_ms }} ms</span></template>
      </p>
    </div>

    <div v-if="node.connection.isolation" class="alert alert-soft alert-warning mb-4 text-sm" role="status">
      {{ $t('Isolated since :time.', { time: formatTime(node.connection.isolation.isolated_at) }) }}
      <span v-if="node.connection.isolation.reason">{{ $t('Reason') }}: {{ node.connection.isolation.reason }}</span>
    </div>

    <section class="mb-4 grid grid-cols-2 gap-3 md:grid-cols-5" :aria-label="$t('Indicators')">
      <div v-for="k in kpis" :key="k.label" class="card border-base-300 border px-4 py-3">
        <p class="text-base-content/60 text-xs">{{ k.label }}</p>
        <p class="truncate font-mono text-lg font-semibold">{{ k.value }}</p>
      </div>
    </section>

    <div class="grid gap-4 xl:grid-cols-2">
      <section class="card border-base-300 border" aria-labelledby="srv-id">
        <div class="card-body gap-3">
          <h2 id="srv-id" class="font-semibold">{{ $t('Identification') }}</h2>
          <dl class="grid grid-cols-[auto_1fr] gap-x-6 gap-y-1.5 text-sm">
            <dt class="text-base-content/60">{{ $t('Label') }}</dt><dd>{{ id.label ?? '—' }}</dd>
            <dt class="text-base-content/60">{{ $t('Hostname') }}</dt><dd class="font-mono">{{ id.name }}</dd>
            <dt class="text-base-content/60">IPv4</dt><dd class="font-mono">{{ id.ipv4 ?? '—' }}</dd>
            <dt class="text-base-content/60">IPv6</dt><dd class="font-mono">{{ id.ipv6 ?? '—' }}</dd>
            <dt class="text-base-content/60">{{ $t('Location') }}</dt><dd>{{ id.location ?? '—' }}</dd>
            <dt class="text-base-content/60">{{ $t('Environment') }}</dt><dd>{{ id.environment ? $t(`setting.environment.${id.environment}`) : '—' }}</dd>
            <dt class="text-base-content/60">{{ $t('Cluster') }}</dt><dd>{{ id.cluster?.name ?? '—' }}</dd>
            <dt class="text-base-content/60">{{ $t('Software') }}</dt><dd>{{ $t(`driver.${id.driver}`) }} <span class="font-mono">{{ id.version ?? '' }}</span></dd>
          </dl>
        </div>
      </section>

      <section class="card border-base-300 border" aria-labelledby="srv-role">
        <div class="card-body gap-3">
          <h2 id="srv-role" class="font-semibold">{{ $t('Role & scope') }}</h2>
          <dl class="grid grid-cols-[auto_1fr] gap-x-6 gap-y-1.5 text-sm">
            <dt class="text-base-content/60">{{ $t('Role') }}</dt>
            <dd v-if="declared.length" class="flex flex-wrap gap-1">
              <span v-for="r in declared" :key="r" class="badge badge-soft badge-primary badge-sm">{{ $t(`server_role.${r}`) }}</span>
            </dd>
            <dd v-else class="flex flex-wrap gap-1">
              <span v-for="r in serverRoles.filter((r) => hasRole(caps, r))" :key="r" class="badge badge-soft badge-primary badge-sm">{{ $t(`server_role.${r}`) }}</span>
              <span v-if="!serverRoles.some((r) => hasRole(caps, r))">—</span>
            </dd>
            <template v-if="node.role.external">
              <dt class="text-base-content/60">{{ $t('Mode') }}</dt><dd>{{ node.role.sync_mode ? $t(`sync_mode.${node.role.sync_mode}`) : '—' }}</dd>
            </template>
            <dt class="text-base-content/60">{{ $t('Capabilities') }}</dt>
            <dd class="flex flex-wrap gap-1">
              <span v-for="(on, cap) in caps" v-show="on" :key="cap" class="badge badge-soft badge-sm">{{ $t(`capability.${cap}`) }}</span>
            </dd>
          </dl>
        </div>
      </section>

      <section class="card border-base-300 border" aria-labelledby="srv-conn">
        <div class="card-body gap-3">
          <h2 id="srv-conn" class="font-semibold">{{ $t('Connection with MagicDNS') }}</h2>
          <dl class="grid grid-cols-[auto_1fr] gap-x-6 gap-y-1.5 text-sm">
            <dt class="text-base-content/60">{{ $t('Status') }}</dt>
            <dd><span class="badge badge-soft badge-sm" :class="statusBadge[status]">{{ $t(`node.${status}`) }}</span></dd>
            <template v-if="node.connection.endpoint">
              <dt class="text-base-content/60">{{ $t('Endpoint') }}</dt><dd class="truncate font-mono">{{ node.connection.endpoint }}</dd>
            </template>
            <dt class="text-base-content/60">{{ $t('Last heartbeat') }}</dt><dd>{{ formatTime(node.connection.last_heartbeat_at) }}</dd>
            <template v-if="configStateLabels[node.connection.config.state]">
              <dt class="text-base-content/60">{{ $t('Configuration') }}</dt>
              <dd>
                {{ $t(configStateLabels[node.connection.config.state]) }}
                <span v-if="node.connection.config.state === 'pending'" class="text-base-content/60 font-mono text-xs">rev {{ node.connection.config.applied_revision }} → {{ node.connection.config.revision }}</span>
              </dd>
            </template>
          </dl>
          <ul v-if="node.alerts.length" class="space-y-1 text-sm" :aria-label="$t('Node alerts')">
            <li v-for="(a, i) in node.alerts" :key="i" class="flex items-start gap-2">
              <span class="badge badge-soft badge-sm shrink-0" :class="{ 'badge-error': a.severity === 'crit', 'badge-warning': a.severity === 'warn' }">{{ a.kind }}</span>
              <span class="min-w-0 break-words">{{ a.message }}</span>
            </li>
          </ul>
        </div>
      </section>

      <section class="card border-base-300 border" aria-labelledby="srv-proto">
        <div class="card-body gap-3">
          <h2 id="srv-proto" class="font-semibold">{{ $t('Listen protocols') }}</h2>
          <dl v-if="protocols" class="grid grid-cols-[auto_1fr] gap-x-6 gap-y-1.5 text-sm">
            <template v-for="p in protocols" :key="p.label">
              <dt class="text-base-content/60">{{ p.label }}</dt><dd class="break-all font-mono">{{ p.value }}</dd>
            </template>
          </dl>
          <template v-else-if="declaredProtocols">
            <dl class="grid grid-cols-[auto_1fr] gap-x-6 gap-y-1.5 text-sm">
              <template v-for="p in declaredProtocols" :key="p.label">
                <dt class="text-base-content/60">{{ p.label }}</dt><dd class="break-all font-mono">{{ p.value }}</dd>
              </template>
            </dl>
            <p class="text-base-content/60 text-xs">{{ $t('Informative: kept on the panel, not applied to the server.') }}</p>
          </template>
          <p v-else class="text-base-content/60 text-sm">{{ $t('Not managed by the panel (configured on the server itself).') }}</p>
        </div>
      </section>

      <section v-if="showTransfer" class="card border-base-300 border" aria-labelledby="srv-xfr">
        <div class="card-body gap-3">
          <h2 id="srv-xfr" class="font-semibold">{{ $t('Zone transfer') }}</h2>
          <dl v-if="node.transfer" class="grid grid-cols-[auto_1fr] gap-x-6 gap-y-1.5 text-sm">
            <dt class="text-base-content/60">{{ $t('Mode') }}</dt><dd>{{ node.transfer.ixfr ? $t('IXFR when possible, AXFR otherwise') : $t('AXFR only') }}</dd>
            <dt class="text-base-content/60">{{ $t('Concurrent transfers') }}</dt><dd class="font-mono">{{ node.transfer.max_concurrent ?? '—' }}</dd>
            <dt class="text-base-content/60">{{ $t('Timeout (s)') }}</dt><dd class="font-mono">{{ node.transfer.timeout_secs ?? '—' }}</dd>
            <dt class="text-base-content/60">{{ $t('SOA check every (s)') }}</dt><dd class="font-mono">{{ node.transfer.soa_check_secs ?? '—' }}</dd>
            <dt class="text-base-content/60">{{ $t('Full AXFR once a week') }}</dt><dd>{{ yesNo(node.transfer.weekly_full_axfr) }}</dd>
          </dl>
          <dl v-if="service?.transfer" class="grid grid-cols-[auto_1fr] gap-x-6 gap-y-1.5 text-sm">
            <template v-if="!node.transfer">
              <dt class="text-base-content/60">{{ $t('Mode') }}</dt><dd>{{ service.transfer.ixfr ? $t('IXFR when possible, AXFR otherwise') : $t('AXFR only') }}</dd>
              <dt class="text-base-content/60">NOTIFY</dt><dd>{{ yesNo(service.transfer.notify) }}</dd>
              <dt class="text-base-content/60">{{ $t('Also notify') }}</dt><dd class="break-all font-mono">{{ list(service.transfer.also_notify) ?? '—' }}</dd>
              <dt class="text-base-content/60">XoT</dt><dd>{{ yesNo(service.transfer.xot) }}</dd>
            </template>
            <dt class="text-base-content/60">{{ $t('TSIG key') }}</dt><dd class="font-mono">{{ service.transfer.tsig_key || '—' }}</dd>
            <dt class="text-base-content/60">{{ $t('Allow transfer to') }}</dt><dd class="break-all font-mono">{{ list(service.transfer.allow_transfer) ?? '—' }}</dd>
          </dl>
          <p v-if="service?.transfer" class="text-base-content/60 text-xs">{{ $t('TSIG key and allow-transfer as declared on the server form.') }}</p>
          <p v-else-if="!node.transfer" class="text-base-content/60 text-sm">{{ $t('Not managed by the panel (configured on the server itself).') }}</p>
        </div>
      </section>

      <section v-if="showForwarding" class="card border-base-300 border" aria-labelledby="srv-fwd">
        <div class="card-body gap-3">
          <h2 id="srv-fwd" class="font-semibold">{{ $t('Forwarding') }}</h2>
          <dl v-if="node.forwarding" class="grid grid-cols-[auto_1fr] gap-x-6 gap-y-1.5 text-sm">
            <dt class="text-base-content/60">{{ $t('Recursion') }}</dt><dd>{{ node.forwarding.enabled === false ? $t('Disabled') : node.forwarding.mode ?? '—' }}</dd>
            <dt class="text-base-content/60">{{ $t('Upstreams') }}</dt><dd class="break-all font-mono">{{ list(node.forwarding.upstreams) ?? '—' }}</dd>
            <dt class="text-base-content/60">{{ $t('Allowed clients') }}</dt><dd class="break-all font-mono">{{ list(node.forwarding.allow) ?? '—' }}</dd>
            <dt class="text-base-content/60">{{ $t('DNSSEC validation') }}</dt><dd>{{ yesNo(node.forwarding.dnssec_validation) }}</dd>
            <dt class="text-base-content/60">{{ $t('QNAME minimization') }}</dt><dd>{{ yesNo(node.forwarding.qname_minimization) }}</dd>
          </dl>
          <dl v-if="service?.resolution" class="grid grid-cols-[auto_1fr] gap-x-6 gap-y-1.5 text-sm">
            <template v-if="!node.forwarding">
              <dt class="text-base-content/60">{{ $t('Upstreams') }}</dt><dd class="break-all font-mono">{{ list(service.resolution.upstreams) ?? '—' }}</dd>
              <dt class="text-base-content/60">{{ $t('Allowed clients') }}</dt><dd class="break-all font-mono">{{ list(service.resolution.allow) ?? '—' }}</dd>
              <dt class="text-base-content/60">{{ $t('DNSSEC validation') }}</dt><dd>{{ yesNo(service.resolution.dnssec_validation) }}</dd>
              <dt class="text-base-content/60">{{ $t('QNAME minimization') }}</dt><dd>{{ yesNo(service.resolution.qname_minimization) }}</dd>
            </template>
            <template v-if="node.role.external">
              <dt class="text-base-content/60">{{ $t('Internal zones') }}</dt><dd class="break-all font-mono">{{ list(service.resolution.internal_zones) ?? '—' }}</dd>
            </template>
          </dl>
          <p v-if="service?.resolution && !node.forwarding" class="text-base-content/60 text-xs">{{ $t('Informative: kept on the panel, not applied to the server.') }}</p>
          <p v-else-if="!node.forwarding" class="text-base-content/60 text-sm">{{ $t('Not managed by the panel (configured on the server itself).') }}</p>
          <p v-if="!node.role.external" class="text-sm"><Link href="/filtering/internal-dns" class="link link-hover">{{ $t('Internal zones are managed in Filtering › Internal DNS.') }}</Link></p>
        </div>
      </section>

      <section class="card border-base-300 border" aria-labelledby="srv-mon">
        <div class="card-body gap-3">
          <h2 id="srv-mon" class="font-semibold">{{ $t('Monitoring') }}</h2>
          <dl v-if="node.monitoring.enabled" class="grid grid-cols-[auto_1fr] gap-x-6 gap-y-1.5 text-sm">
            <dt class="text-base-content/60">{{ $t('Check interval (s)') }}</dt><dd class="font-mono">{{ node.monitoring.settings.interval_seconds }}</dd>
            <dt class="text-base-content/60">{{ $t('Timeout (ms)') }}</dt><dd class="font-mono">{{ node.monitoring.settings.timeout_ms }}</dd>
            <dt class="text-base-content/60">{{ $t('Test query') }}</dt><dd class="font-mono">{{ node.monitoring.settings.test_query ?? '—' }}</dd>
            <dt class="text-base-content/60">{{ $t('Lag threshold (s)') }}</dt><dd class="font-mono">{{ node.monitoring.settings.lag_threshold_seconds }}</dd>
            <dt class="text-base-content/60">{{ $t('Alert on failure') }}</dt><dd>{{ yesNo(node.monitoring.settings.alert) }}</dd>
            <dt class="text-base-content/60">{{ $t('Withdraw from the NS set after 3 failures') }}</dt><dd>{{ yesNo(node.monitoring.settings.withdraw_ns) }}</dd>
            <dt class="text-base-content/60">{{ $t('Last check') }}</dt><dd>{{ formatTime(node.monitoring.checked_at) }}</dd>
            <dt class="text-base-content/60">{{ $t('Consecutive failures') }}</dt>
            <dd class="font-mono" :class="{ 'text-error': node.monitoring.failures > 0 }">{{ node.monitoring.failures }}</dd>
          </dl>
          <p v-else class="text-base-content/60 text-sm">{{ $t('Monitoring is off for this server.') }}</p>
          <p v-if="node.monitoring.last_error" class="text-error text-sm" role="alert">{{ node.monitoring.last_error }}</p>
          <p v-if="node.monitoring.withdrawn_at" class="alert alert-soft alert-warning text-sm" role="status">
            {{ $t('NS records withdrawn from the zones since :time.', { time: formatTime(node.monitoring.withdrawn_at) }) }}
          </p>
        </div>
      </section>

      <section class="card border-base-300 border xl:col-span-2" aria-labelledby="srv-zones">
        <div class="card-body gap-3">
          <h2 id="srv-zones" class="font-semibold">{{ $t('Zones served') }} <span class="text-base-content/60 font-mono text-sm font-normal">{{ node.zones.length }}</span></h2>
          <div v-if="node.zones.length" class="overflow-x-auto">
            <table class="table-sm table">
              <thead>
                <tr><th>{{ $t('Zone') }}</th><th>{{ $t('Serial') }}</th><th>{{ $t('Local serial') }}</th><th>{{ $t('Lag') }}</th><th>{{ $t('Synced') }}</th><th>{{ $t('Status') }}</th></tr>
              </thead>
              <tbody>
                <tr v-for="z in node.zones" :key="z.zone_id">
                  <td>
                    <Link :href="`/zones/${z.zone_id}`" class="link link-hover font-mono">{{ z.zone }}</Link>
                    <ul v-if="z.warnings.length" class="text-warning mt-1 space-y-0.5 text-xs" :aria-label="$t('Sync warnings')">
                      <li v-for="(w, i) in z.warnings" :key="i" class="flex items-start gap-1"><TriangleAlert class="mt-0.5 size-3.5 shrink-0" :stroke-width="1.5" aria-hidden="true" /> {{ w }}</li>
                    </ul>
                  </td>
                  <td class="font-mono">{{ z.zone_serial }}</td>
                  <td class="font-mono" :class="{ 'text-warning': z.synced_serial !== z.zone_serial }">{{ z.synced_serial ?? '—' }}</td>
                  <td class="font-mono">{{ formatLag(z.lag_ms) }}</td>
                  <td class="whitespace-nowrap">{{ formatTime(z.synced_at) }}</td>
                  <td><span class="badge badge-soft badge-sm" :class="zoneBadge[z.status]">{{ $t(`sync.${z.status}`) }}</span></td>
                </tr>
              </tbody>
            </table>
          </div>
          <p v-else class="text-base-content/60 text-sm">{{ $t('This server serves no zones from the panel yet.') }}</p>
          <div v-if="filterWarnings.length" class="alert alert-soft alert-warning flex-col items-start gap-1 text-sm" role="status">
            <p class="font-medium">{{ $t('Filtering sync warnings') }}</p>
            <ul class="list-inside list-disc"><li v-for="(w, i) in filterWarnings" :key="i" class="break-words">{{ w }}</li></ul>
          </div>
        </div>
      </section>
    </div>

    <IsolateNodeDialog v-if="can.manage" ref="isolateDialog" :url="`/nodes/${id.id}/isolate`" :name="id.name" />

    <dialog ref="editDialog" class="bg-base-100 text-base-content m-auto w-full max-w-xl rounded-[13px] p-0 backdrop:bg-black/40" :aria-label="$t('Edit server')">
      <form class="max-h-[85vh] space-y-4 overflow-y-auto p-5" @submit.prevent="saveProfile">
        <h2 class="text-lg font-semibold">{{ $t('Edit :name', { name: id.name }) }}</h2>
        <h3 class="text-sm font-semibold">{{ $t('Identification') }}</h3>
        <NodeProfileFields :form="profile" part="identity" id-prefix="profile" />
        <h3 class="text-sm font-semibold">{{ $t('Role & scope') }}</h3>
        <NodeServiceFields :form="profile" part="role" id-prefix="profile" />
        <template v-if="editTransfer">
          <h3 class="text-sm font-semibold">{{ $t('Zone transfer') }}</h3>
          <NodeServiceFields :form="profile" part="transfer" id-prefix="profile" :native="!node.role.external" :tsig-keys="tsigKeys" />
        </template>
        <template v-if="editResolution">
          <h3 class="text-sm font-semibold">{{ $t('Resolution') }}</h3>
          <NodeServiceFields :form="profile" part="resolution" id-prefix="profile" :native="!node.role.external" />
        </template>
        <h3 class="text-sm font-semibold">{{ $t('Protocols') }}</h3>
        <NodeServiceFields :form="profile" part="protocols" id-prefix="profile" :native="!node.role.external" />
        <p v-if="Object.keys(profile.errors).some((k) => k.startsWith('config.'))" class="text-error text-sm" role="alert">
          {{ Object.entries(profile.errors).find(([k]) => k.startsWith('config.'))?.[1] }}
        </p>
        <h3 class="text-sm font-semibold">{{ $t('Monitoring') }}</h3>
        <NodeProfileFields :form="profile" part="monitoring" id-prefix="profile" />
        <div class="flex justify-end gap-2 pt-2">
          <button type="button" class="btn btn-text btn-sm" @click="editDialog?.close()">{{ $t('Cancel') }}</button>
          <button type="submit" class="btn btn-primary btn-sm" :disabled="profile.processing">{{ $t('Save') }}</button>
        </div>
      </form>
    </dialog>
  </AppLayout>
</template>
