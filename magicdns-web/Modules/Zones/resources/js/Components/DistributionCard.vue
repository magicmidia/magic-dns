<script setup lang="ts">
import { Link, useForm } from '@inertiajs/vue3';
import { ArrowLeftRight, Boxes, Pencil } from 'lucide-vue-next';
import { computed, ref } from 'vue';

/**
 * Where the zone is published (D11): clusters (empty = all, Q10) and catalog membership (C7). Saved with
 * `PUT /zones/{zone}` (partial body), with the publishing mode, critical flag and visibility (C34).
 */
const props = defineProps<{
    zoneId: string;
    clusterIds: string[];
    clusters: { id: string; name: string }[];
    inCatalog: boolean;
    /** Catalog membership only applies to native zones with transfer on. */
    catalogEligible: boolean;
    zoneName: string;
    publishMode: 'auto' | 'manual';
    critical: boolean;
    visibility: 'external' | 'internal';
    canEdit: boolean;
}>();
const names = computed(() =>
    props.clusterIds.length ? props.clusterIds.map((id) => props.clusters.find((c) => c.id === id)?.name ?? id).join(', ') : null,
);
const editing = ref(false);
const form = useForm({ cluster_ids: [...props.clusterIds], in_catalog: props.inCatalog, publish_mode: props.publishMode, critical: props.critical, visibility: props.visibility });
const save = () =>
    form
        .transform(({ in_catalog, ...d }) => ({ ...d, ...(props.catalogEligible ? { in_catalog } : {}) }))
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
        <div>
          <dt class="text-base-content/60 text-xs">{{ $t('Publication') }}</dt>
          <dd>
            {{ publishMode === 'manual' ? $t('Two steps (draft, then publish)') : $t('Immediate') }}
            <span v-if="critical" class="badge badge-soft badge-warning badge-xs ml-1">{{ $t('Critical') }}</span>
          </dd>
        </div>
        <div>
          <dt class="text-base-content/60 text-xs">{{ $t('Visibility') }}</dt>
          <dd>{{ visibility === 'internal' ? $t('Internal') : $t('External') }}</dd>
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
        <label class="flex flex-col gap-1">
          <span class="text-base-content/60 text-xs">{{ $t('Publication') }}</span>
          <select v-model="form.publish_mode" class="select select-sm w-full">
            <option value="auto">{{ $t('Immediate') }}</option>
            <option value="manual">{{ $t('Two steps (draft, then publish)') }}</option>
          </select>
        </label>
        <p v-if="form.errors.publish_mode" class="text-error text-xs" role="alert">{{ form.errors.publish_mode }}</p>
        <label class="flex cursor-pointer items-center gap-2">
          <input v-model="form.critical" type="checkbox" class="checkbox checkbox-sm" /> {{ $t('Critical zone (a second user approves changes)') }}
        </label>
        <label class="flex flex-col gap-1">
          <span class="text-base-content/60 text-xs">{{ $t('Visibility') }}</span>
          <select v-model="form.visibility" class="select select-sm w-full">
            <option value="external">{{ $t('External') }}</option>
            <option value="internal">{{ $t('Internal') }}</option>
          </select>
        </label>
        <div class="flex justify-end gap-2">
          <button type="button" class="btn btn-text btn-sm" @click="form.reset(); form.clearErrors(); editing = false">{{ $t('Cancel') }}</button>
          <button type="submit" class="btn btn-primary btn-sm" :disabled="form.processing">{{ $t('Save') }}</button>
        </div>
      </form>
      <Link :href="`/replications?zone=${encodeURIComponent(zoneName.replace(/\.$/, ''))}`" class="link link-hover flex w-fit items-center gap-1 text-xs">
        <ArrowLeftRight class="size-3.5" :stroke-width="1.5" /> {{ $t('Transfers of this zone') }}
      </Link>
    </div>
  </div>
</template>
