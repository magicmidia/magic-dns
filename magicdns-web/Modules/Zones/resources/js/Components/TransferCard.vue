<script setup lang="ts">
import { useForm } from '@inertiajs/vue3';
import { ArrowLeftRight, Pencil } from 'lucide-vue-next';
import { computed, ref } from 'vue';
import FormField from '@/Components/FormField.vue';
import { destinationErrors, parseDestinations } from '../zoneTypes';

const props = defineProps<{
    zoneId: string;
    type: string;
    transferAllow: string[];
    alsoNotify: string[];
    tsigKeyId: string | null;
    tsigKeys: { id: string; name: string }[];
    canEdit: boolean;
}>();

// Native zones: who may AXFR + whom to NOTIFY; slave zones: only the TSIG key towards the masters (docs/12 §4).
const native = props.type === 'native';
const editing = ref(false);
const form = useForm({ allow: props.transferAllow.join('\n'), notify: props.alsoNotify.join('\n'), tsig_key_id: props.tsigKeyId ?? '' });
const keyName = computed(() => props.tsigKeys.find((k) => k.id === props.tsigKeyId)?.name ?? null);
const errors = (field: string) => destinationErrors(form.errors, field);

const save = () =>
    form
        .transform((d) => ({
            ...(native ? { transfer_allow: parseDestinations(d.allow), also_notify: parseDestinations(d.notify) } : {}),
            tsig_key_id: d.tsig_key_id || null,
        }))
        .put(`/zones/${props.zoneId}/transfer`, {
            preserveScroll: true,
            onSuccess: () => {
                form.defaults();
                editing.value = false;
            },
        });
</script>

<template>
  <div class="card border-base-300 border">
    <div class="card-body gap-2 text-sm">
      <div class="flex items-center justify-between">
        <h3 class="flex items-center gap-1 font-medium"><ArrowLeftRight class="size-4" :stroke-width="1.5" /> {{ $t('Transfer') }}</h3>
        <button v-if="canEdit && !editing" class="btn btn-text btn-xs btn-square" :aria-label="$t('Edit')" @click="editing = true">
          <Pencil class="size-4" :stroke-width="1.5" />
        </button>
      </div>

      <dl v-if="!editing" class="space-y-2">
        <template v-if="native">
          <div>
            <dt class="text-base-content/60 text-xs">{{ $t('AXFR allowed from') }}</dt>
            <dd class="font-mono break-all">{{ transferAllow.join(', ') || $t('Nobody') }}</dd>
          </div>
          <div>
            <dt class="text-base-content/60 text-xs">{{ $t('Also notify') }}</dt>
            <dd class="font-mono break-all">{{ alsoNotify.join(', ') || '—' }}</dd>
          </div>
        </template>
        <div>
          <dt class="text-base-content/60 text-xs">{{ $t('TSIG key') }}</dt>
          <dd class="font-mono break-all">{{ keyName ?? $t('None') }}</dd>
        </div>
      </dl>

      <form v-else class="space-y-2" @submit.prevent="save">
        <template v-if="native">
          <FormField id="xfr-allow" :label="$t('AXFR allowed from (CIDR, one per line)')">
            <textarea id="xfr-allow" v-model="form.allow" rows="3" class="textarea w-full font-mono text-sm" placeholder="192.0.2.0/24" />
            <p v-for="m in errors('transfer_allow')" :key="m" class="text-error mt-1 text-xs" role="alert">{{ m }}</p>
          </FormField>
          <FormField id="xfr-notify" :label="$t('Also notify (IP[:port], one per line)')">
            <textarea id="xfr-notify" v-model="form.notify" rows="2" class="textarea w-full font-mono text-sm" placeholder="192.0.2.53" />
            <p v-for="m in errors('also_notify')" :key="m" class="text-error mt-1 text-xs" role="alert">{{ m }}</p>
          </FormField>
        </template>
        <FormField id="xfr-key" :label="$t('TSIG key')" :error="form.errors.tsig_key_id">
          <select id="xfr-key" v-model="form.tsig_key_id" class="select select-sm w-full">
            <option value="">{{ $t('None') }}</option>
            <option v-for="k in tsigKeys" :key="k.id" :value="k.id">{{ k.name }}</option>
          </select>
        </FormField>
        <div class="flex justify-end gap-2">
          <button type="button" class="btn btn-text btn-sm" @click="form.reset(); form.clearErrors(); editing = false">{{ $t('Cancel') }}</button>
          <button type="submit" class="btn btn-primary btn-sm" :disabled="form.processing">{{ $t('Save') }}</button>
        </div>
      </form>
    </div>
  </div>
</template>
