<script setup lang="ts">
import { useForm } from '@inertiajs/vue3';
import { Boxes, Pencil } from 'lucide-vue-next';
import { computed, ref } from 'vue';

/**
 * Where the zone is published (D11): clusters (empty = all, Q10) and catalog membership (C7). Saved with
 * `PUT /zones/{zone}` (partial body). The publishing mode (C34) joins when the backend has it.
 */
const props = defineProps<{
    zoneId: string;
    clusterIds: string[];
    clusters: { id: string; name: string }[];
    inCatalog: boolean;
    /** Catalog membership only applies to native zones with transfer on. */
    catalogEligible: boolean;
    canEdit: boolean;
}>();
const names = computed(() =>
    props.clusterIds.length ? props.clusterIds.map((id) => props.clusters.find((c) => c.id === id)?.name ?? id).join(', ') : null,
);
const editing = ref(false);
const form = useForm({ cluster_ids: [...props.clusterIds], in_catalog: props.inCatalog });
const save = () =>
    form
        .transform((d) => ({ cluster_ids: d.cluster_ids, ...(props.catalogEligible ? { in_catalog: d.in_catalog } : {}) }))
        .put(`/zones/${props.zoneId}`, {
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
        <h3 class="flex items-center gap-1 font-medium"><Boxes class="size-4" :stroke-width="1.5" /> {{ $t('Distribution') }}</h3>
        <button v-if="canEdit && !editing" class="btn btn-text btn-xs btn-square" :aria-label="$t('Edit')" @click="editing = true">
          <Pencil class="size-4" :stroke-width="1.5" />
        </button>
      </div>

      <dl v-if="!editing" class="space-y-2">
        <div>
          <dt class="text-base-content/60 text-xs">{{ $t('Clusters') }}</dt>
          <dd>{{ names ?? $t('All clusters') }}</dd>
        </div>
        <div v-if="catalogEligible">
          <dt class="text-base-content/60 text-xs">{{ $t('Catalog zone') }}</dt>
          <dd>{{ inCatalog ? $t('Included') : $t('Not included') }}</dd>
        </div>
      </dl>

      <form v-else class="space-y-2" @submit.prevent="save">
        <fieldset v-if="clusters.length">
          <legend class="text-base-content/60 mb-1 text-xs">{{ $t('Clusters') }}</legend>
          <label v-for="c in clusters" :key="c.id" class="flex cursor-pointer items-center gap-2">
            <input v-model="form.cluster_ids" type="checkbox" class="checkbox checkbox-sm" :value="c.id" /> {{ c.name }}
          </label>
          <p class="text-base-content/60 mt-1 text-xs">{{ $t('None selected = served by all clusters.') }}</p>
          <p v-if="form.errors.cluster_ids" class="text-error text-xs" role="alert">{{ form.errors.cluster_ids }}</p>
        </fieldset>
        <label v-if="catalogEligible" class="flex cursor-pointer items-center gap-2">
          <input v-model="form.in_catalog" type="checkbox" class="checkbox checkbox-sm" /> {{ $t('Include in the catalog zone') }}
        </label>
        <div class="flex justify-end gap-2">
          <button type="button" class="btn btn-text btn-sm" @click="form.reset(); form.clearErrors(); editing = false">{{ $t('Cancel') }}</button>
          <button type="submit" class="btn btn-primary btn-sm" :disabled="form.processing">{{ $t('Save') }}</button>
        </div>
      </form>
    </div>
  </div>
</template>
