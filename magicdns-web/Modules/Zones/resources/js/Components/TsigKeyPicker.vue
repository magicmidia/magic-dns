<script setup lang="ts">
import FormField from '@/Components/FormField.vue';

/**
 * TSIG key of a secondary zone (D10): name or ID of an existing key (`tsig_key` of POST /zones). `keys`, when the page
 * has them, only feed suggestions; keys are created under Security → TSIG keys.
 */
defineProps<{ keys?: { id: string; name: string }[]; error?: string }>();
const tsigKey = defineModel<string>({ required: true });
</script>

<template>
  <FormField id="zone-tsig" :label="$t('TSIG key towards the masters')" :error="error">
    <input id="zone-tsig" v-model="tsigKey" class="input w-full font-mono" :class="{ 'is-invalid': error }" list="zone-tsig-options" maxlength="255" :placeholder="$t('Key name (optional)')" autocomplete="off" />
    <datalist v-if="keys?.length" id="zone-tsig-options">
      <option v-for="k in keys" :key="k.id" :value="k.name" />
    </datalist>
    <p class="text-base-content/60 mt-1 text-xs">{{ $t('Existing key, created under Security → TSIG keys.') }}</p>
  </FormField>
</template>
