<script setup lang="ts">
import { Link, type InertiaForm } from '@inertiajs/vue3';
import FormField from '@/Components/FormField.vue';
import { declaredRoles, type NodeProfileData } from '../driverTypes';

/**
 * Server form steps "Função e escopo", "Transferência", "Resolução" and "Protocolos" (M-SRV, docs/16 C32), shared by
 * the add-server wizard and the server detail page. `native` (magic-dnsd): the applicable fields go to the node's
 * configuration; on external engines everything is informative.
 */
const props = defineProps<{
    form: InertiaForm<NodeProfileData>;
    part: 'role' | 'transfer' | 'resolution' | 'protocols';
    idPrefix: string;
    native?: boolean;
    /** Names of the TSIG keys (Segurança › Chaves TSIG) offered on the Transferência step. */
    tsigKeys?: string[];
}>();

const splitList = (event: Event) => (event.target as HTMLInputElement).value.split(/[\s,]+/).filter(Boolean);
/** First error of a list field or of any of its items (`service.x.y.3`). */
const errorOf = (key: string): string | undefined => {
    const errors = props.form.errors as Record<string, string>;
    return errors[key] ?? Object.entries(errors).find(([k]) => k.startsWith(`${key}.`))?.[1];
};
const protocols = [
    { key: 'dot', label: 'DNS over TLS', placeholder: '0.0.0.0:853' },
    { key: 'doh', label: 'DNS over HTTPS', placeholder: '0.0.0.0:443' },
    { key: 'doq', label: 'DNS over QUIC', placeholder: '0.0.0.0:853' },
] as const;
</script>

<template>
  <fieldset v-if="part === 'role'">
    <legend class="label-text mb-1 text-sm">{{ $t('Role') }}</legend>
    <div class="grid gap-2 sm:grid-cols-2">
      <label v-for="r in declaredRoles" :key="r" class="flex cursor-pointer items-center gap-2 text-sm">
        <input v-model="form.server_roles" type="checkbox" class="checkbox checkbox-sm checkbox-primary" :value="r" /> {{ $t(`server_role.${r}`) }}
      </label>
    </div>
    <p v-if="errorOf('server_roles')" class="text-error mt-1 text-xs" role="alert">{{ errorOf('server_roles') }}</p>
  </fieldset>

  <div v-else-if="part === 'transfer'" class="space-y-3">
    <div class="grid gap-3 sm:grid-cols-2">
      <FormField :id="`${idPrefix}-tsig`" :label="$t('TSIG key')" :error="errorOf('service.transfer.tsig_key')">
        <select :id="`${idPrefix}-tsig`" v-model="form.service.transfer.tsig_key" class="select w-full font-mono">
          <option value="">{{ $t('None') }}</option>
          <option v-for="key in tsigKeys ?? []" :key="key" :value="key">{{ key }}</option>
        </select>
      </FormField>
      <FormField :id="`${idPrefix}-allow-xfr`" :label="$t('Allow transfer to')" :error="errorOf('service.transfer.allow_transfer')">
        <input :id="`${idPrefix}-allow-xfr`" :value="form.service.transfer.allow_transfer.join(', ')" class="input w-full font-mono" placeholder="192.0.2.0/24" @change="form.service.transfer.allow_transfer = splitList($event)" />
      </FormField>
      <FormField :id="`${idPrefix}-also-notify`" :label="$t('Also notify')" :error="errorOf('service.transfer.also_notify')">
        <input :id="`${idPrefix}-also-notify`" :value="form.service.transfer.also_notify.join(', ')" class="input w-full font-mono" placeholder="192.0.2.10" @change="form.service.transfer.also_notify = splitList($event)" />
      </FormField>
    </div>
    <div class="flex flex-wrap gap-x-6 gap-y-2 text-sm">
      <label class="flex cursor-pointer items-center gap-2"><input v-model="form.service.transfer.ixfr" type="checkbox" class="switch switch-primary switch-sm" /> {{ $t('IXFR when possible, AXFR otherwise') }}</label>
      <label class="flex cursor-pointer items-center gap-2"><input v-model="form.service.transfer.notify" type="checkbox" class="switch switch-primary switch-sm" /> NOTIFY</label>
      <label class="flex cursor-pointer items-center gap-2"><input v-model="form.service.transfer.xot" type="checkbox" class="switch switch-primary switch-sm" /> XoT</label>
    </div>
    <p class="text-base-content/60 text-xs">{{ native ? $t('IXFR, NOTIFY, also-notify and XoT are saved to this node\'s configuration; TSIG key and allow-transfer are informative.') : $t('Informative: kept on the panel, not applied to the server.') }}</p>
  </div>

  <div v-else-if="part === 'resolution'" class="space-y-3">
    <div class="grid gap-3 sm:grid-cols-2">
      <FormField :id="`${idPrefix}-upstreams`" :label="$t('Upstreams')" :error="errorOf('service.resolution.upstreams')">
        <input :id="`${idPrefix}-upstreams`" :value="form.service.resolution.upstreams.join(', ')" class="input w-full font-mono" placeholder="tls://1.1.1.1" @change="form.service.resolution.upstreams = splitList($event)" />
      </FormField>
      <FormField :id="`${idPrefix}-clients`" :label="$t('Allowed clients')" :error="errorOf('service.resolution.allow')">
        <input :id="`${idPrefix}-clients`" :value="form.service.resolution.allow.join(', ')" class="input w-full font-mono" placeholder="10.0.0.0/8" @change="form.service.resolution.allow = splitList($event)" />
      </FormField>
      <FormField v-if="!native" :id="`${idPrefix}-internal`" :label="$t('Internal zones')" :error="errorOf('service.resolution.internal_zones')">
        <input :id="`${idPrefix}-internal`" :value="form.service.resolution.internal_zones.join(', ')" class="input w-full font-mono" placeholder="corp.lan" @change="form.service.resolution.internal_zones = splitList($event)" />
      </FormField>
    </div>
    <div class="flex flex-wrap gap-x-6 gap-y-2 text-sm">
      <label class="flex cursor-pointer items-center gap-2"><input v-model="form.service.resolution.dnssec_validation" type="checkbox" class="switch switch-primary switch-sm" /> {{ $t('DNSSEC validation') }}</label>
      <label class="flex cursor-pointer items-center gap-2"><input v-model="form.service.resolution.qname_minimization" type="checkbox" class="switch switch-primary switch-sm" /> {{ $t('QNAME minimization') }}</label>
    </div>
    <p v-if="native" class="text-base-content/60 text-xs">
      {{ $t('Upstreams, allowed clients and the switches are saved to this node\'s configuration.') }}
      <Link href="/filtering/internal-dns" class="link link-hover">{{ $t('Internal zones are managed in Filtering › Internal DNS.') }}</Link>
    </p>
    <p v-else class="text-base-content/60 text-xs">{{ $t('Informative: kept on the panel, not applied to the server.') }}</p>
  </div>

  <div v-else class="space-y-3">
    <label class="flex cursor-pointer items-center gap-2 text-sm">
      <input v-model="form.service.protocols.dns" type="checkbox" class="switch switch-primary switch-sm" :disabled="native" /> {{ $t('DNS on port 53 (UDP/TCP)') }}
    </label>
    <FormField v-for="p in protocols" :id="`${idPrefix}-${p.key}`" :key="p.key" :label="p.label" :error="errorOf(`service.protocols.${p.key}`)">
      <input :id="`${idPrefix}-${p.key}`" :value="form.service.protocols[p.key].join(', ')" class="input w-full font-mono" :placeholder="p.placeholder" @change="form.service.protocols[p.key] = splitList($event)" />
    </FormField>
    <p class="text-base-content/60 text-xs">{{ $t('Listen addresses (ip:port), blank = off.') }} {{ native ? $t('Saved to this node\'s configuration.') : $t('Informative: kept on the panel, not applied to the server.') }}</p>
  </div>
</template>
