<script setup lang="ts">
import { useForm } from '@inertiajs/vue3';
import { Pencil, Plus, RefreshCw, Trash2 } from 'lucide-vue-next';
import { ref } from 'vue';

/** ZoneUpdateGrantController::grants row; `types` already resolved (default list when `default_types`). */
export interface UpdateGrant {
    id: string;
    tsig_key_id: string;
    tsig_key: string;
    types: string[];
    default_types: boolean;
    name_suffix: string | null;
}

/**
 * RFC 2136 grants of a native zone (D13, C3): which TSIG key may update which types under which name suffix.
 * Saved as a whole list with `PUT /zones/{zone}/update-grants`.
 */
const props = defineProps<{
    zoneId: string;
    zoneName: string;
    grants: UpdateGrant[];
    /** SecuritySettings.dynamic_update_enabled: off = every UPDATE is REFUSED. */
    enabled: boolean;
    tsigKeys: { id: string; name: string }[];
    recordTypes: string[];
    canEdit: boolean;
}>();

const editing = ref(false);
type GrantInput = { tsig_key_id: string; types: string[]; name_suffix: string };
const form = useForm({ grants: props.grants.map((g): GrantInput => ({ tsig_key_id: g.tsig_key_id, types: [...g.types], name_suffix: g.name_suffix ?? '' })) });
const add = () => form.grants.push({ tsig_key_id: props.tsigKeys[0]?.id ?? '', types: ['A', 'AAAA'], name_suffix: '' });
const toggleType = (grant: GrantInput, type: string) => {
    grant.types = grant.types.includes(type) ? grant.types.filter((t) => t !== type) : [...grant.types, type];
};
const save = () =>
    form
        // Body takes `tsig_key` (ULID or name); [] types = the server's default set.
        .transform((d) => ({ grants: d.grants.map((g) => ({ tsig_key: g.tsig_key_id, types: g.types, name_suffix: g.name_suffix.trim() || null })) }))
        .put(`/zones/${props.zoneId}/update-grants`, {
            preserveScroll: true,
            onSuccess: () => {
                form.defaults();
                editing.value = false;
            },
        });
// RFC 2136 never touches DNSSEC types; SOA is managed by the server.
const updatableTypes = () => props.recordTypes.filter((t) => !['SOA', 'DNSKEY', 'RRSIG', 'NSEC', 'NSEC3', 'NSEC3PARAM', 'DS'].includes(t));
</script>

<template>
  <div class="card border-base-300 border">
    <div class="card-body gap-2 text-sm">
      <div class="flex items-center justify-between">
        <h3 class="flex items-center gap-1 font-medium"><RefreshCw class="size-4" :stroke-width="1.5" /> {{ $t('Dynamic update (RFC 2136)') }}</h3>
        <button v-if="canEdit && !editing" class="btn btn-text btn-xs btn-square" :aria-label="$t('Edit')" @click="editing = true">
          <Pencil class="size-4" :stroke-width="1.5" />
        </button>
      </div>
      <p v-if="!enabled" class="text-warning text-xs" role="status">{{ $t('Dynamic update is turned off in the security settings: nodes refuse every UPDATE.') }}</p>

      <template v-if="!editing">
        <ul v-if="grants.length" class="space-y-1.5">
          <li v-for="g in grants" :key="g.id">
            <p class="font-mono text-xs">{{ g.tsig_key }}</p>
            <p class="text-base-content/60 text-xs">
              <span class="font-mono">{{ g.types.join(' ') || '—' }}</span><span v-if="g.default_types" class="text-base-content/50"> ({{ $t('default') }})</span> ·
              <span class="font-mono">{{ g.name_suffix || zoneName }}</span>
            </p>
          </li>
        </ul>
        <p v-else class="text-base-content/60 text-xs">{{ $t('No grants: UPDATE messages for this zone are refused.') }}</p>
      </template>

      <form v-else class="space-y-3" @submit.prevent="save">
        <fieldset v-for="(g, i) in form.grants" :key="i" class="border-base-300 space-y-2 rounded-lg border p-2">
          <div class="flex items-center gap-2">
            <select v-model="g.tsig_key_id" class="select select-sm min-w-0 flex-1 font-mono" :aria-label="$t('TSIG key')" required>
              <option v-for="k in tsigKeys" :key="k.id" :value="k.id">{{ k.name }}</option>
            </select>
            <button type="button" class="btn btn-text btn-xs btn-square text-error" :aria-label="$t('Remove grant')" @click="form.grants.splice(i, 1)">
              <Trash2 class="size-4" :stroke-width="1.5" />
            </button>
          </div>
          <div class="flex flex-wrap gap-1" role="group" :aria-label="$t('Allowed types')">
            <button
              v-for="t in updatableTypes()"
              :key="t"
              type="button"
              class="btn btn-xs font-mono"
              :class="g.types.includes(t) ? 'btn-soft btn-primary' : 'btn-outline'"
              :aria-pressed="g.types.includes(t)"
              @click="toggleType(g, t)"
            >
              {{ t }}
            </button>
          </div>
          <label class="flex items-center gap-1 text-xs">
            <span class="text-base-content/60 shrink-0">{{ $t('Name suffix') }}</span>
            <input v-model="g.name_suffix" class="input input-sm min-w-0 flex-1 font-mono" :placeholder="zoneName" />
          </label>
          <p v-for="(m, k) in form.errors" v-show="String(k).startsWith(`grants.${i}.`)" :key="k" class="text-error text-xs" role="alert">{{ m }}</p>
        </fieldset>
        <p v-if="!tsigKeys.length" class="text-base-content/60 text-xs">{{ $t('Create a TSIG key first (Security › TSIG keys).') }}</p>
        <button v-else type="button" class="btn btn-soft btn-sm w-full" @click="add"><Plus class="size-4" :stroke-width="1.5" /> {{ $t('Add grant') }}</button>
        <div class="flex justify-end gap-2">
          <button type="button" class="btn btn-text btn-sm" @click="form.reset(); form.clearErrors(); editing = false">{{ $t('Cancel') }}</button>
          <button type="submit" class="btn btn-primary btn-sm" :disabled="form.processing">{{ $t('Save') }}</button>
        </div>
      </form>
    </div>
  </div>
</template>
