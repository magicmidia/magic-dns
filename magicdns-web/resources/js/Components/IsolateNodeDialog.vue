<script setup lang="ts">
import { useForm } from '@inertiajs/vue3';
import { Ban } from 'lucide-vue-next';
import { ref } from 'vue';
import FormField from '@/Components/FormField.vue';

/**
 * "Isolate node" with an optional reason (Q6): Topology posts to /nodes/{id}/isolate, the Incident Center to
 * /incidents/{id}/node/isolate. The reason lands on the node, the audit log and the incident timeline.
 */
const props = defineProps<{ url: string; name: string }>();

const dialog = ref<HTMLDialogElement | null>(null);
const form = useForm({ reason: '' });
const open = () => {
    form.reset();
    form.clearErrors();
    dialog.value?.showModal();
};
const submit = () =>
    form
        .transform((d) => ({ reason: d.reason.trim() || null }))
        .post(props.url, { preserveScroll: true, onSuccess: () => dialog.value?.close() });

defineExpose({ open });
</script>

<template>
  <dialog ref="dialog" class="bg-base-100 text-base-content m-auto w-full max-w-md rounded-[13px] p-0 backdrop:bg-black/40" :aria-label="$t('Isolate node')">
    <form class="space-y-3 p-5" @submit.prevent="submit">
      <h2 class="text-lg font-semibold">{{ $t('Isolate :name?', { name }) }}</h2>
      <p class="text-base-content/70 text-sm">{{ $t('The node stops receiving zones, filters and configuration until it is reactivated.') }}</p>
      <FormField id="isolate-reason" :label="$t('Reason (optional)')" :error="form.errors.reason">
        <textarea id="isolate-reason" v-model="form.reason" rows="3" maxlength="255" class="textarea w-full" :placeholder="$t('e.g. kernel maintenance')" />
      </FormField>
      <div class="flex justify-end gap-2 pt-2">
        <button type="button" class="btn btn-text btn-sm" @click="dialog?.close()">{{ $t('Cancel') }}</button>
        <button type="submit" class="btn btn-error btn-sm" :disabled="form.processing"><Ban class="size-4" :stroke-width="1.5" /> {{ $t('Isolate node') }}</button>
      </div>
    </form>
  </dialog>
</template>
