<script setup lang="ts">
import { watchDebounced } from '@vueuse/core';
import { X } from 'lucide-vue-next';
import { computed, ref, useId } from 'vue';

/** Zone search (Command Palette lookup, scope `zones`: already limited to what the user may view) with chips. */
export interface ZoneRef {
    id: string;
    name: string;
}
/** `noChips`: the page lists the selection itself. */
const props = defineProps<{ selected: ZoneRef[]; label: string; noChips?: boolean }>();
const emit = defineEmits<{ pick: [zone: ZoneRef]; remove: [zone: ZoneRef] }>();

const id = useId();
const term = ref('');
const results = ref<ZoneRef[]>([]);
const open = ref(false);
const active = ref(0);
const failed = ref(false);
const options = computed(() => results.value.filter((z) => !props.selected.some((s) => s.id === z.id)));

const search = async (q: string) => {
    failed.value = false;
    try {
        results.value = (await window.axios.get('/palette/search', { params: { q, scope: 'zones' } })).data.zones ?? [];
        active.value = 0;
    } catch {
        failed.value = true;
    }
};
watchDebounced(term, search, { debounce: 200 });
const focus = () => {
    open.value = true;
    // Empty term = the first zones, so the list is useful before typing.
    if (!results.value.length) search(term.value);
};
const choose = (zone: ZoneRef | undefined) => {
    if (!zone) return;
    emit('pick', { id: zone.id, name: zone.name });
    term.value = '';
};
const onKey = (event: KeyboardEvent) => {
    if (event.key === 'ArrowDown') active.value = Math.min(active.value + 1, options.value.length - 1);
    else if (event.key === 'ArrowUp') active.value = Math.max(active.value - 1, 0);
    else if (event.key === 'Enter') choose(options.value[active.value]);
    else if (event.key === 'Escape') open.value = false;
    else return;
    event.preventDefault();
};
</script>

<template>
  <div class="relative">
    <label :for="`${id}-input`" class="label-text mb-1 block text-sm">{{ label }}</label>
    <ul v-if="selected.length && !noChips" class="mb-2 flex flex-wrap gap-1" :aria-label="$t('Selected zones')">
      <li v-for="zone in selected" :key="zone.id" class="badge badge-soft gap-1 font-mono">
        {{ zone.name }}
        <button type="button" class="opacity-60 hover:opacity-100" :aria-label="$t('Remove :name', { name: zone.name })" @click="emit('remove', zone)">
          <X class="size-3" :stroke-width="1.5" />
        </button>
      </li>
    </ul>
    <input
      :id="`${id}-input`"
      v-model="term"
      type="search"
      class="input input-sm w-full"
      role="combobox"
      autocomplete="off"
      :aria-expanded="open && options.length > 0"
      :aria-controls="`${id}-list`"
      :aria-activedescendant="open && options[active] ? `${id}-opt-${active}` : undefined"
      :placeholder="$t('Search zones…')"
      @focus="focus"
      @input="open = true"
      @blur="open = false"
      @keydown="onKey"
    />
    <ul
      v-if="open && options.length"
      :id="`${id}-list`"
      role="listbox"
      class="bg-base-100 border-base-300 absolute inset-x-0 z-10 mt-1 max-h-56 overflow-y-auto rounded-lg border shadow-md"
    >
      <li
        v-for="(zone, i) in options"
        :id="`${id}-opt-${i}`"
        :key="zone.id"
        role="option"
        :aria-selected="i === active"
        class="cursor-pointer px-3 py-1.5 font-mono text-sm"
        :class="{ 'bg-base-200': i === active }"
        @mousedown.prevent="choose(zone)"
      >
        {{ zone.name }}
      </li>
    </ul>
    <p v-if="failed" class="text-error mt-1 text-xs" role="alert">{{ $t('Could not search zones.') }}</p>
  </div>
</template>
