<script setup lang="ts">
import { computed } from 'vue';
import FormField from '@/Components/FormField.vue';

/**
 * TSIG key of a secondary zone (D10): an existing key or a new one (name + algorithm; the server generates the
 * secret and shows it once on the zone page).
 */
const props = defineProps<{
    keys: { id: string; name: string }[];
    algorithms: string[];
    canCreate: boolean;
    errors: Record<string, string | undefined>;
}>();
const keyId = defineModel<string>('keyId', { required: true });
const newKey = defineModel<{ name: string; algorithm: string } | null>('newKey', { required: true });

const NEW = '__new__';
const choice = computed({
    get: () => (newKey.value ? NEW : keyId.value),
    set: (value: string) => {
        if (value === NEW) {
            keyId.value = '';
            newKey.value = { name: '', algorithm: props.algorithms.includes('hmac-sha256') ? 'hmac-sha256' : props.algorithms[0] ?? 'hmac-sha256' };
        } else {
            newKey.value = null;
            keyId.value = value;
        }
    },
});
</script>

<template>
  <div class="space-y-2">
    <FormField id="zone-tsig" :label="$t('TSIG key towards the masters')" :error="errors.tsig_key_id">
      <select id="zone-tsig" v-model="choice" class="select w-full font-mono">
        <option value="">{{ $t('None') }}</option>
        <option v-for="k in keys" :key="k.id" :value="k.id">{{ k.name }}</option>
        <option v-if="canCreate" :value="NEW">{{ $t('+ Create a new key') }}</option>
      </select>
    </FormField>
    <div v-if="newKey" class="bg-base-200/60 grid gap-2 rounded-lg p-3 sm:grid-cols-[1fr_11rem]">
      <FormField id="zone-tsig-name" :label="$t('Name (domain name)')" :error="errors['tsig_key.name']">
        <input id="zone-tsig-name" v-model="newKey.name" class="input input-sm w-full font-mono" placeholder="transfer.example.com" maxlength="253" required />
      </FormField>
      <FormField id="zone-tsig-alg" :label="$t('Algorithm')" :error="errors['tsig_key.algorithm']">
        <select id="zone-tsig-alg" v-model="newKey.algorithm" class="select select-sm w-full font-mono">
          <option v-for="a in algorithms" :key="a" :value="a">{{ a }}</option>
        </select>
      </FormField>
      <p class="text-base-content/60 text-xs sm:col-span-2">{{ $t('The secret is generated and shown once after the zone is created.') }}</p>
    </div>
  </div>
</template>
