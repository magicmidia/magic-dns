<script setup lang="ts">
import { useForm } from '@inertiajs/vue3';
import { Pencil } from 'lucide-vue-next';
import { computed, ref } from 'vue';
import FormField from '@/Components/FormField.vue';
import { destinationErrors, destinationsField, parseDestinations } from '../zoneTypes';

const props = defineProps<{ zoneId: string; type: string; destinations: string[]; canEdit: boolean }>();

const field = destinationsField(props.type);
const title = field === 'masters' ? 'Masters' : 'Forwarders';
const editing = ref(false);
const form = useForm({ text: props.destinations.join('\n') });
const messages = computed(() => destinationErrors(form.errors, field));

const save = () =>
    form
        .transform(({ text }) => ({ [field]: parseDestinations(text) }))
        .put(`/zones/${props.zoneId}/destinations`, {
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
        <h3 class="font-medium">{{ $t(title) }}</h3>
        <button v-if="canEdit && !editing" class="btn btn-text btn-xs btn-square" :aria-label="$t('Edit')" @click="editing = true">
          <Pencil class="size-4" :stroke-width="1.5" />
        </button>
      </div>

      <ul v-if="!editing" class="space-y-1 font-mono">
        <li v-for="d in destinations" :key="d" class="break-all">{{ d }}</li>
      </ul>

      <form v-else class="space-y-2" @submit.prevent="save">
        <FormField id="zone-destinations" :label="$t(field === 'masters' ? 'Masters (one per line)' : 'Forwarders (one per line)')">
          <textarea id="zone-destinations" v-model="form.text" rows="5" class="textarea w-full font-mono text-sm" required />
          <p v-for="message in messages" :key="message" class="text-error mt-1 text-xs" role="alert">{{ message }}</p>
        </FormField>
        <div class="flex justify-end gap-2">
          <button type="button" class="btn btn-text btn-sm" @click="form.reset(); form.clearErrors(); editing = false">{{ $t('Cancel') }}</button>
          <button type="submit" class="btn btn-primary btn-sm" :disabled="form.processing">{{ $t('Save') }}</button>
        </div>
      </form>
    </div>
  </div>
</template>
