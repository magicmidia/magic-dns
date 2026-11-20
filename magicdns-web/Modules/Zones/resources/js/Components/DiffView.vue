<script lang="ts">
export interface DiffLine {
    content: string;
    ttl: number;
    priority: number | null;
}

export interface FieldDiff {
    field: string;
    from: unknown;
    to: unknown;
}

/** Server-side revision diff (RevisionDiff::compare, docs/14 §2). */
export interface ZoneDiff {
    records: { name: string; type: string; status: 'added' | 'removed' | 'changed'; removed: DiffLine[]; added: DiffLine[] }[];
    soa: FieldDiff[];
    settings: FieldDiff[];
    summary: { added: number; removed: number; changed: number };
}
</script>

<script setup lang="ts">
import { computed } from 'vue';
import { relativeName } from '../recordValidation';

const props = defineProps<{ diff: ZoneDiff; zoneName: string }>();

// Git-style: one block per owner name, "-" lines before "+" lines.
const groups = computed(() => {
    const byName = new Map<string, { sign: '+' | '-'; type: string; line: DiffLine }[]>();
    for (const set of props.diff.records) {
        const lines = byName.get(set.name) ?? [];
        lines.push(...set.removed.map((line) => ({ sign: '-' as const, type: set.type, line })));
        lines.push(...set.added.map((line) => ({ sign: '+' as const, type: set.type, line })));
        byName.set(set.name, lines);
    }
    return [...byName.entries()];
});
const show = (value: unknown) => (typeof value === 'object' && value !== null ? JSON.stringify(value) : String(value ?? '—'));
const empty = computed(() => !props.diff.records.length && !props.diff.soa.length && !props.diff.settings.length);
</script>

<template>
  <div class="space-y-3 text-sm">
    <p class="flex gap-3 font-mono text-xs">
      <span class="text-success">+{{ diff.summary.added }}</span>
      <span class="text-error">−{{ diff.summary.removed }}</span>
      <span class="text-warning">~{{ diff.summary.changed }}</span>
    </p>
    <p v-if="empty" class="text-base-content/60">{{ $t('No differences.') }}</p>

    <div v-for="[name, lines] in groups" :key="name" class="border-base-300 overflow-x-auto rounded-lg border">
      <p class="bg-base-200 px-3 py-1 font-mono text-xs font-medium">{{ relativeName(name, zoneName) }}</p>
      <pre class="m-0 font-mono text-xs leading-5"><code><span
        v-for="(l, i) in lines"
        :key="i"
        class="block whitespace-pre-wrap break-all px-3"
        :class="l.sign === '+' ? 'bg-success/10 text-success' : 'bg-error/10 text-error'"
      >{{ l.sign }} {{ l.type.padEnd(6) }} {{ String(l.line.ttl).padStart(6) }} {{ l.line.priority !== null ? `${l.line.priority} ` : '' }}{{ l.line.content }}</span></code></pre>
    </div>

    <table v-if="diff.soa.length || diff.settings.length" class="table table-xs">
      <thead>
        <tr>
          <th>{{ $t('Setting') }}</th>
          <th>{{ $t('From') }}</th>
          <th>{{ $t('To') }}</th>
        </tr>
      </thead>
      <tbody class="font-mono">
        <tr v-for="f in diff.soa" :key="`soa-${f.field}`">
          <td>SOA {{ f.field }}</td>
          <td class="text-error break-all">{{ show(f.from) }}</td>
          <td class="text-success break-all">{{ show(f.to) }}</td>
        </tr>
        <tr v-for="f in diff.settings" :key="`set-${f.field}`">
          <td>{{ f.field }}</td>
          <td class="text-error break-all">{{ show(f.from) }}</td>
          <td class="text-success break-all">{{ show(f.to) }}</td>
        </tr>
      </tbody>
    </table>
  </div>
</template>
