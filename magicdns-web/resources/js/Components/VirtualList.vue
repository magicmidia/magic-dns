<script setup lang="ts">
import { useVirtualizer } from '@tanstack/vue-virtual';
import { computed, ref } from 'vue';

/**
 * Rows rendered through TanStack Virtual (Query Logs, zone records > 500): the slot draws row `index`; rows may change
 * height (expanded details) and are re-measured. With `virtual` false every row is rendered in normal flow.
 */
const props = withDefaults(
    defineProps<{ count: number; virtual?: boolean; estimateSize?: number; rowKey?: (index: number) => string | number; scrollClass?: string }>(),
    { virtual: true, estimateSize: 30, rowKey: undefined, scrollClass: 'h-[60vh]' },
);

const scroller = ref<HTMLElement | null>(null);
const virtualizer = useVirtualizer(
    computed(() => ({
        count: props.virtual ? props.count : 0,
        getScrollElement: () => scroller.value,
        estimateSize: () => props.estimateSize,
        overscan: 20,
        getItemKey: props.rowKey,
    })),
);
const measure = (el: unknown) => {
    if (el instanceof Element) virtualizer.value.measureElement(el);
};

defineExpose({
    scrollToIndex: (index: number) =>
        props.virtual ? virtualizer.value.scrollToIndex(index, { align: 'center' }) : scroller.value?.children[index]?.scrollIntoView({ block: 'center' }),
});
</script>

<template>
  <div ref="scroller" :class="virtual ? ['overflow-y-auto', scrollClass] : ''">
    <div v-if="virtual" :style="{ height: `${virtualizer.getTotalSize()}px`, position: 'relative' }">
      <div
        v-for="item in virtualizer.getVirtualItems()"
        :key="String(item.key)"
        :ref="measure"
        :data-index="item.index"
        class="absolute left-0 top-0 w-full"
        :style="{ transform: `translateY(${item.start}px)` }"
      >
        <slot :index="item.index" />
      </div>
    </div>
    <template v-else>
      <div v-for="index in count" :key="rowKey ? rowKey(index - 1) : index">
        <slot :index="index - 1" />
      </div>
    </template>
    <slot v-if="!count" name="empty" />
  </div>
</template>
