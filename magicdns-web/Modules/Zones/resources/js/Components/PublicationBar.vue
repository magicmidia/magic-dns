<script setup lang="ts">
import { router } from '@inertiajs/vue3';
import { trans } from 'laravel-vue-i18n';
import { Check, Clock, Send, Undo2, X } from 'lucide-vue-next';
import { computed, ref } from 'vue';
import DiffView, { type ZoneDiff } from './DiffView.vue';

export interface Publication {
    publish_mode: 'auto' | 'manual';
    critical: boolean;
    manual: boolean;
    pending: ZoneDiff | null;
    change_request: {
        id: string;
        status: string;
        requested_by: string | null;
        requested_by_name?: string | null;
        comment: string | null;
        diff: ZoneDiff;
        decided_by: string | null;
        decided_by_name?: string | null;
        decided_at: string | null;
        created_at: string | null;
    } | null;
}

/**
 * Two-step publication (docs/16 C34, M-REG): "N pending changes — Publish / Discard" on a zone that publishes manually
 * and the open change request of a critical zone (the author may only withdraw it; another user with zone rights decides).
 */
const props = defineProps<{ zoneId: string; zoneName: string; publication: Publication; userId: string | null; canPublish: boolean; canDecide: boolean }>();

const options = { preserveScroll: true };
const comment = ref('');
const reason = ref('');
const showDiff = ref(false);
const summary = computed(() => props.publication.pending?.summary ?? { added: 0, removed: 0, changed: 0 });
const pendingCount = computed(() => summary.value.added + summary.value.removed + summary.value.changed);
const request = computed(() => (props.publication.change_request?.status === 'pending' ? props.publication.change_request : null));
const ownRequest = computed(() => request.value !== null && request.value.requested_by === props.userId);
const date = (iso: string | null) => (iso ? new Date(iso).toLocaleString([], { dateStyle: 'short', timeStyle: 'short' }) : '—');

const publish = () => router.post(`/zones/${props.zoneId}/publish`, { comment: comment.value || null }, { ...options, onSuccess: () => (comment.value = '') });
const discard = () => {
    if (confirm(trans('Discard the :count pending changes? The records go back to the last published version.', { count: String(pendingCount.value) }))) {
        router.post(`/zones/${props.zoneId}/discard`, {}, options);
    }
};
const decide = (action: 'approve' | 'reject') => {
    if (!request.value) return;
    router.post(`/zones/${props.zoneId}/change-requests/${request.value.id}/${action}`, action === 'reject' ? { comment: reason.value || null } : {}, options);
};
</script>

<template>
  <div class="space-y-3">
    <div v-if="request" class="card border-warning/50 bg-warning/5 border" role="region" :aria-label="$t('Change request')">
      <div class="card-body gap-2 text-sm">
        <h3 class="flex flex-wrap items-center gap-2 font-medium">
          <Clock class="text-warning size-4" :stroke-width="1.5" /> {{ $t('Awaiting approval') }}
          <span class="text-base-content/60 text-xs font-normal">
            {{ ownRequest ? $t('Requested by you') : request.requested_by_name ? $t('Requested by :name', { name: request.requested_by_name }) : $t('Requested by another user') }} · {{ date(request.created_at) }}
          </span>
          <span class="font-mono text-xs font-normal">+{{ request.diff.summary.added }} −{{ request.diff.summary.removed }} ~{{ request.diff.summary.changed }}</span>
        </h3>
        <p v-if="request.comment" class="text-base-content/80">“{{ request.comment }}”</p>
        <button type="button" class="link link-hover w-fit text-xs" :aria-expanded="showDiff" @click="showDiff = !showDiff">
          {{ showDiff ? $t('Hide changes') : $t('Show changes') }}
        </button>
        <div v-if="showDiff" class="bg-base-100 max-h-[40vh] overflow-y-auto rounded-lg p-2"><DiffView :diff="request.diff" :zone-name="zoneName" /></div>
        <div v-if="ownRequest" class="flex justify-end">
          <button type="button" class="btn btn-soft btn-sm" @click="decide('reject')"><Undo2 class="size-4" :stroke-width="1.5" /> {{ $t('Withdraw request') }}</button>
        </div>
        <div v-else-if="canDecide" class="flex flex-wrap items-center justify-end gap-2">
          <input v-model="reason" class="input input-sm min-w-48 flex-1" maxlength="500" :placeholder="$t('Reason (optional, on rejection)')" :aria-label="$t('Rejection reason')" />
          <button type="button" class="btn btn-soft btn-error btn-sm" @click="decide('reject')"><X class="size-4" :stroke-width="1.5" /> {{ $t('Reject') }}</button>
          <button type="button" class="btn btn-success btn-sm" @click="decide('approve')"><Check class="size-4" :stroke-width="1.5" /> {{ $t('Approve and publish') }}</button>
        </div>
        <p v-else class="text-base-content/60 text-xs">{{ $t('Another user with rights on this zone must approve it.') }}</p>
      </div>
    </div>

    <div v-if="publication.manual && pendingCount > 0" class="alert alert-soft alert-info flex flex-wrap items-center gap-2" role="status">
      <span class="font-medium">{{ $t(':count pending changes', { count: String(pendingCount) }) }}</span>
      <span class="font-mono text-xs">+{{ summary.added }} −{{ summary.removed }} ~{{ summary.changed }}</span>
      <template v-if="canPublish">
        <input v-model="comment" class="input input-sm ml-auto min-w-48 flex-1" maxlength="500" :placeholder="$t('Comment (optional)')" :aria-label="$t('Publication comment')" />
        <button type="button" class="btn btn-soft btn-sm" @click="discard"><Undo2 class="size-4" :stroke-width="1.5" /> {{ $t('Discard') }}</button>
        <button type="button" class="btn btn-primary btn-sm" @click="publish">
          <Send class="size-4" :stroke-width="1.5" /> {{ publication.critical ? $t('Request approval') : $t('Publish') }}
        </button>
      </template>
    </div>
  </div>
</template>
