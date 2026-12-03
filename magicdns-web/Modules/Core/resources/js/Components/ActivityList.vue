<script setup lang="ts">
/** ActivityResource rows (own or a user's actions), newest first. */
export interface ActivityEntry {
    id: string;
    description: string;
    event: string | null;
    subject: { type: string; id: string | null } | null;
    created_at: string | null;
}
defineProps<{ entries: ActivityEntry[] }>();
</script>

<template>
  <ul class="divide-base-300 divide-y">
    <li v-for="e in entries" :key="e.id" class="flex flex-wrap items-baseline gap-x-3 gap-y-0.5 py-2 text-sm">
      <span class="min-w-0 flex-1">{{ e.description }}</span>
      <span v-if="e.subject" class="text-base-content/60 font-mono text-xs">{{ e.subject.type }}</span>
      <span class="text-base-content/50 whitespace-nowrap text-xs">{{ e.created_at ? new Date(e.created_at).toLocaleString() : '' }}</span>
    </li>
    <li v-if="!entries.length" class="text-base-content/60 py-6 text-center text-sm">{{ $t('No activity yet.') }}</li>
  </ul>
</template>
