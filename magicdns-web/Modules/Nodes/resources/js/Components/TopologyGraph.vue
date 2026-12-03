<script setup lang="ts">
import { computed } from 'vue';

export type EdgeState = 'flowing' | 'synced' | 'lagging' | 'down' | 'idle';

export interface GraphNode {
    id: string;
    name: string;
    statusLabel: string;
    edge: EdgeState;
}

/**
 * Replication graph (Tela 2, D6) in plain SVG: Control Plane in the middle, nodes on a ring. Edges flow from the
 * primary to the replica while a transfer is recent, pulse amber/red on lag or failure; CSS animations stop under
 * prefers-reduced-motion. Nodes are buttons (Enter/Space open the drawer).
 */
const props = defineProps<{ nodes: GraphNode[]; selectedId: string | null; centerLabel: string }>();
const emit = defineEmits<{ select: [id: string] }>();

const RADIUS = 175;
const placed = computed(() => {
    const count = Math.max(props.nodes.length, 1);
    return props.nodes.map((node, i) => {
        const angle = (2 * Math.PI * i) / count - Math.PI / 2;
        return { ...node, x: Math.cos(angle) * RADIUS, y: Math.sin(angle) * RADIUS };
    });
});

const stroke: Record<EdgeState, string> = {
    flowing: 'stroke-success edge-flow',
    synced: 'stroke-success',
    lagging: 'stroke-warning edge-pulse',
    down: 'stroke-error edge-pulse',
    idle: 'stroke-base-content/30',
};
const fill: Record<EdgeState, string> = {
    flowing: 'fill-success',
    synced: 'fill-success',
    lagging: 'fill-warning',
    down: 'fill-error',
    idle: 'fill-base-content/35',
};
// Edges stop short of the circles so the dashes never run under them.
const segment = (x: number, y: number) => {
    const length = Math.hypot(x, y) || 1;
    return { x1: (x / length) * 32, y1: (y / length) * 32, x2: x - (x / length) * 20, y2: y - (y / length) * 20 };
};
</script>

<template>
  <svg viewBox="-260 -225 520 460" class="size-full select-none" role="group" :aria-label="$t('Replication graph')">
    <g>
      <line
        v-for="node in placed"
        :key="`edge-${node.id}`"
        v-bind="segment(node.x, node.y)"
        :class="stroke[node.edge]"
        :stroke-width="node.edge === 'lagging' || node.edge === 'down' ? 2.5 : 2"
        :stroke-dasharray="node.edge === 'lagging' ? '6 5' : undefined"
        stroke-linecap="round"
      />
    </g>
    <g aria-hidden="true">
      <circle r="28" class="fill-primary" />
      <text y="48" text-anchor="middle" class="fill-base-content text-[12px] font-medium">{{ centerLabel }}</text>
    </g>
    <g
      v-for="node in placed"
      :key="node.id"
      :transform="`translate(${node.x} ${node.y})`"
      class="node cursor-pointer outline-none"
      role="button"
      tabindex="0"
      :aria-label="`${node.name} · ${node.statusLabel}`"
      :aria-pressed="selectedId === node.id"
      @click="emit('select', node.id)"
      @keydown.enter.prevent="emit('select', node.id)"
      @keydown.space.prevent="emit('select', node.id)"
    >
      <circle r="24" class="focus-ring fill-transparent stroke-transparent" stroke-width="2" stroke-dasharray="3 3" />
      <circle r="17" :class="fill[node.edge]" />
      <circle v-if="selectedId === node.id" r="22" class="stroke-primary fill-none" stroke-width="2" />
      <line v-if="node.edge === 'down'" x1="-6" y1="-6" x2="6" y2="6" class="stroke-error-content" stroke-width="2.5" stroke-linecap="round" />
      <text y="34" text-anchor="middle" class="fill-base-content font-mono text-[11px]">{{ node.name }}</text>
    </g>
  </svg>
</template>

<style scoped>
.edge-flow {
  stroke-dasharray: 7 7;
  animation: edge-flow 0.9s linear infinite;
}
@keyframes edge-flow {
  to {
    stroke-dashoffset: -14;
  }
}
.edge-pulse {
  animation: edge-pulse 1.4s ease-in-out infinite;
}
@keyframes edge-pulse {
  50% {
    opacity: 0.3;
  }
}
.node:focus-visible .focus-ring {
  stroke: var(--color-primary);
}
@media (prefers-reduced-motion: reduce) {
  .edge-flow,
  .edge-pulse {
    animation: none;
  }
}
</style>
