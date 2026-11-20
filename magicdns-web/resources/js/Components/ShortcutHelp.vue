<script setup lang="ts">
import { X } from 'lucide-vue-next';
import { ref, watch } from 'vue';

const open = defineModel<boolean>('open', { required: true });
const dialog = ref<HTMLDialogElement | null>(null);
const isMac = typeof navigator !== 'undefined' && /Mac|iPhone|iPad/.test(navigator.platform);

// docs/14 §5; none fires while a text field has focus.
const shortcuts = [
    { keys: [isMac ? '⌘' : 'Ctrl', 'K'], label: 'Command palette' },
    { keys: ['?'], label: 'This help' },
    { keys: ['/'], label: 'Focus the page search' },
    { keys: ['g', 'o'], label: 'Go to Overview' },
    { keys: ['g', 'z'], label: 'Go to Zones' },
    { keys: ['g', 'n'], label: 'Go to Nodes (Topology)' },
    { keys: ['g', 'i'], label: 'Go to Incidents' },
    { keys: ['g', 'l'], label: 'Go to Query Logs' },
    { keys: ['Esc'], label: 'Close dialogs and drawers' },
];

watch(open, (isOpen) => (isOpen ? dialog.value?.showModal() : dialog.value?.close()));
</script>

<template>
  <dialog
    ref="dialog"
    class="bg-base-100 text-base-content m-auto w-[min(28rem,calc(100vw-2rem))] rounded-[13px] p-0 backdrop:bg-black/40"
    aria-labelledby="shortcut-help-title"
    @close="open = false"
    @click.self="open = false"
  >
    <div class="p-5">
      <div class="mb-3 flex items-center justify-between">
        <h2 id="shortcut-help-title" class="text-lg font-semibold">{{ $t('Keyboard shortcuts') }}</h2>
        <button type="button" class="btn btn-text btn-sm btn-square" :aria-label="$t('Close')" autofocus @click="open = false">
          <X class="size-4" :stroke-width="1.5" />
        </button>
      </div>
      <dl class="divide-base-300 divide-y text-sm">
        <div v-for="s in shortcuts" :key="s.label" class="flex items-center justify-between gap-4 py-2">
          <dt>{{ $t(s.label) }}</dt>
          <dd class="flex shrink-0 items-center gap-1">
            <template v-for="(key, i) in s.keys" :key="key">
              <span v-if="i && s.keys[0] === 'g'" class="text-base-content/50 text-xs">{{ $t('then') }}</span>
              <kbd class="kbd kbd-sm">{{ key }}</kbd>
            </template>
          </dd>
        </div>
      </dl>
    </div>
  </dialog>
</template>
