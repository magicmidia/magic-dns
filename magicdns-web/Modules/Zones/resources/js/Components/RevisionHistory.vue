<script setup lang="ts">
import { router } from '@inertiajs/vue3';
import { History, RotateCcw, X } from 'lucide-vue-next';
import { ref } from 'vue';
import DiffView, { type ZoneDiff } from './DiffView.vue';

interface RevisionRow {
    id: string;
    serial: number;
    diff_summary: { added: number; removed: number } | null;
    created_at: string;
}

const props = defineProps<{ zoneId: string; zoneName: string; serial: number; revisions: RevisionRow[]; canRestore: boolean }>();

const dialog = ref<HTMLDialogElement | null>(null);
const selected = ref<RevisionRow | null>(null);
const diff = ref<ZoneDiff | null>(null);
const loading = ref(false);
const failed = ref(false);
const restoring = ref(false);

// Diff of the selected revision against the current one = exactly what "restore" would change.
const open = async (rev: RevisionRow) => {
    selected.value = rev;
    diff.value = null;
    failed.value = false;
    loading.value = true;
    dialog.value?.showModal();
    try {
        const response = await fetch(`/zones/${props.zoneId}/revisions/${rev.serial}/diff`, {
            headers: { Accept: 'application/json' },
            credentials: 'same-origin',
        });
        if (!response.ok) throw new Error(String(response.status));
        diff.value = ((await response.json()) as { data: ZoneDiff }).data;
    } catch {
        failed.value = true;
    } finally {
        loading.value = false;
    }
};

const restore = () => {
    if (!selected.value) return;
    restoring.value = true;
    router.post(
        `/zones/${props.zoneId}/rollback`,
        { serial: selected.value.serial },
        {
            preserveScroll: true,
            onSuccess: () => dialog.value?.close(),
            onError: (errors) => alert(Object.values(errors).join('\n')),
            onFinish: () => (restoring.value = false),
        },
    );
};
const date = (iso: string) => new Date(iso).toLocaleString();
</script>

<template>
  <div class="card border-base-300 border">
    <div class="card-body gap-2 text-sm">
      <h3 class="flex items-center gap-1 font-medium"><History class="size-4" :stroke-width="1.5" /> {{ $t('Revisions') }}</h3>
      <ul class="-mx-2 space-y-0.5">
        <li v-for="rev in revisions" :key="rev.id">
          <button
            type="button"
            class="hover:bg-base-200 focus-visible:outline-primary flex w-full items-center justify-between gap-2 rounded-lg px-2 py-1 text-left font-mono"
            :aria-label="$t('Compare revision :serial with the current one', { serial: String(rev.serial) })"
            @click="open(rev)"
          >
            <span :class="{ 'font-semibold': rev.serial === serial }">{{ rev.serial }}</span>
            <span v-if="rev.diff_summary" class="text-xs">
              <span class="text-success">+{{ rev.diff_summary.added }}</span>
              <span class="text-error ml-1">−{{ rev.diff_summary.removed }}</span>
            </span>
          </button>
        </li>
      </ul>
    </div>

    <dialog ref="dialog" class="bg-base-100 text-base-content m-auto w-full max-w-3xl rounded-[13px] p-0 backdrop:bg-black/40">
      <div class="space-y-3 p-5">
        <div class="flex items-start gap-2">
          <div class="min-w-0 flex-1">
            <h2 class="text-lg font-semibold">{{ $t('Revision') }} <span class="font-mono">{{ selected?.serial }}</span></h2>
            <p v-if="selected" class="text-base-content/60 text-xs">
              {{ date(selected.created_at) }} · {{ $t('Changes to the current zone (serial :serial) if restored', { serial: String(serial) }) }}
            </p>
          </div>
          <button type="button" class="btn btn-text btn-sm btn-square" :aria-label="$t('Close')" @click="dialog?.close()"><X class="size-4" :stroke-width="1.5" /></button>
        </div>

        <div v-if="loading" class="bg-base-200 h-24 animate-pulse rounded-lg" />
        <p v-else-if="failed" class="text-error text-sm" role="alert">{{ $t('Could not load the diff.') }}</p>
        <div v-else-if="diff" class="max-h-[60vh] overflow-y-auto"><DiffView :diff="diff" :zone-name="zoneName" /></div>

        <div class="flex justify-end gap-2 pt-1">
          <button type="button" class="btn btn-text btn-sm" @click="dialog?.close()">{{ $t('Cancel') }}</button>
          <button
            v-if="canRestore && selected && selected.serial !== serial"
            type="button"
            class="btn btn-primary btn-sm"
            :disabled="!diff || restoring"
            @click="restore"
          >
            <RotateCcw class="size-4" :stroke-width="1.5" /> {{ $t('Restore this revision') }}
          </button>
        </div>
      </div>
    </dialog>
  </div>
</template>
