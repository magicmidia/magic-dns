<script setup lang="ts">
import { onMounted, watch } from 'vue';

/** In-page tabs kept in the URL hash (`/profile#tokens`), with arrow-key navigation (WAI-ARIA tabs). */
const props = defineProps<{ tabs: { key: string; label: string }[]; label: string }>();
const model = defineModel<string>({ required: true });

onMounted(() => {
    const hash = window.location.hash.slice(1);
    if (props.tabs.some((t) => t.key === hash)) model.value = hash;
});
watch(model, (key) => history.replaceState(history.state, '', `#${key}`));

const move = (event: KeyboardEvent, index: number) => {
    const step = event.key === 'ArrowRight' ? 1 : event.key === 'ArrowLeft' ? -1 : 0;
    if (!step) return;
    const next = props.tabs[(index + step + props.tabs.length) % props.tabs.length];
    model.value = next.key;
    (event.currentTarget as HTMLElement).parentElement?.querySelector<HTMLElement>(`[data-tab="${next.key}"]`)?.focus();
};
</script>

<template>
  <div class="tabs tabs-bordered mb-4 overflow-x-auto whitespace-nowrap" role="tablist" :aria-label="label">
    <button
      v-for="(tab, i) in tabs"
      :id="`tab-${tab.key}`"
      :key="tab.key"
      type="button"
      role="tab"
      class="tab shrink-0"
      :class="{ 'tab-active border-primary': model === tab.key }"
      :data-tab="tab.key"
      :aria-selected="model === tab.key"
      :aria-controls="`panel-${tab.key}`"
      :tabindex="model === tab.key ? 0 : -1"
      @click="model = tab.key"
      @keydown="move($event, i)"
    >
      {{ $t(tab.label) }}
    </button>
  </div>
</template>
