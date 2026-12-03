<script setup lang="ts">
import FormField from '@/Components/FormField.vue';
import { isSecretField, type CredentialField } from '../driverTypes';

/**
 * The driver's own credential form (docs/13). When `keepSecrets` is set (editing a node), secret fields (password,
 * textarea) start empty and an empty value keeps the stored one (C13b): secrets never travel back to the browser.
 * `suggestions` feeds a datalist for free-text fields (e.g. `rpz_source_node`: magic-dnsd node addresses).
 */
const props = defineProps<{
    fields: CredentialField[];
    idPrefix: string;
    errorFor: (name: string) => string | undefined;
    keepSecrets?: boolean;
    suggestions?: Record<string, { value: string; label: string }[]>;
}>();
const credentials = defineModel<Record<string, string | number | boolean>>({ required: true });

const kept = (field: CredentialField) => Boolean(props.keepSecrets) && isSecretField(field);
const options = (field: CredentialField) => props.suggestions?.[field.name] ?? [];
</script>

<template>
  <template v-for="field in fields" :key="field.name">
    <label v-if="field.type === 'checkbox'" class="flex items-start gap-2 text-sm">
      <input v-model="credentials[field.name]" type="checkbox" class="checkbox checkbox-sm mt-0.5" />
      <span>
        {{ $t(field.label) }}
        <span v-if="field.help" class="text-base-content/60 block text-xs">{{ $t(field.help) }}</span>
      </span>
    </label>
    <FormField
      v-else
      :id="`${idPrefix}-${field.name}`"
      :label="$t(field.label) + (field.required && !kept(field) ? ' *' : '')"
      :error="errorFor(field.name)"
    >
      <textarea
        v-if="field.type === 'textarea'"
        :id="`${idPrefix}-${field.name}`"
        v-model="credentials[field.name] as string"
        class="textarea w-full font-mono text-xs"
        :class="{ 'is-invalid': errorFor(field.name) }"
        rows="4"
        :placeholder="kept(field) ? $t('Leave blank to keep the current value') : field.placeholder ?? ''"
        :required="field.required && !kept(field)"
        autocomplete="off"
      />
      <select v-else-if="field.type === 'select'" :id="`${idPrefix}-${field.name}`" v-model="credentials[field.name]" class="select w-full" :required="field.required">
        <option v-if="!field.required" value="">—</option>
        <option v-for="option in field.options" :key="option.value" :value="option.value">{{ $t(option.label) }}</option>
      </select>
      <input
        v-else
        :id="`${idPrefix}-${field.name}`"
        v-model="credentials[field.name]"
        :type="field.type === 'password' ? 'password' : field.type === 'number' ? 'number' : field.type === 'url' ? 'url' : 'text'"
        class="input w-full font-mono"
        :class="{ 'is-invalid': errorFor(field.name) }"
        :placeholder="kept(field) ? $t('Leave blank to keep the current value') : field.placeholder ?? ''"
        :required="field.required && !kept(field)"
        :list="options(field).length ? `${idPrefix}-${field.name}-options` : undefined"
        autocomplete="off"
      />
      <datalist v-if="options(field).length" :id="`${idPrefix}-${field.name}-options`">
        <option v-for="o in options(field)" :key="o.value" :value="o.value">{{ o.label }}</option>
      </datalist>
      <p v-if="field.help" class="text-base-content/60 mt-1 text-xs">{{ $t(field.help) }}</p>
    </FormField>
  </template>
</template>
