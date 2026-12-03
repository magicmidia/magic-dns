<script setup lang="ts">
import { router } from '@inertiajs/vue3';
import { ref, watch } from 'vue';

/** "Allow internal destinations" of integrations and webhooks (one setting, shown on both tabs). */
const props = defineProps<{ allowed: boolean }>();
const value = ref(props.allowed);
watch(() => props.allowed, (v) => (value.value = v));
const saving = ref(false);
const save = () =>
    router.put('/integrations/destinations', { allow_internal_destinations: value.value }, {
        preserveScroll: true,
        onStart: () => (saving.value = true),
        onFinish: () => (saving.value = false),
        onError: () => (value.value = props.allowed),
    });
</script>

<template>
  <label class="card border-base-300 mb-4 flex cursor-pointer flex-row items-start gap-3 border p-3 text-sm">
    <input v-model="value" type="checkbox" class="switch switch-primary switch-sm mt-0.5" :disabled="saving" aria-describedby="internal-destinations-help" @change="save" />
    <span>
      {{ $t('Allow internal destinations') }}
      <span id="internal-destinations-help" class="text-base-content/60 block text-xs">{{ $t('When off, private, loopback, link-local and unique-local addresses are refused as destinations.') }}</span>
    </span>
  </label>
</template>
