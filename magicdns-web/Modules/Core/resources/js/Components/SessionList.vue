<script setup lang="ts">
import { router } from '@inertiajs/vue3';
import { trans } from 'laravel-vue-i18n';
import { LogOut } from 'lucide-vue-next';

export interface PanelSession {
    key: string;
    ip: string | null;
    network: 'internal' | 'external';
    country: string | null;
    user_agent: string | null;
    last_activity: string;
    current: boolean;
}

/** Panel sessions (docs/16 C22) of the profile or of a user: end one or all the others. `base` = DELETE target. */
const props = defineProps<{ sessions: PanelSession[]; base: string }>();

const end = (session?: PanelSession) => {
    const question = session ? 'End this session?' : 'End all other sessions?';
    if (confirm(trans(question))) router.delete(session ? `${props.base}/${session.key}` : props.base, { preserveScroll: true });
};
</script>

<template>
  <div>
    <div class="overflow-x-auto">
      <table class="table-sm table">
        <thead>
          <tr>
            <th>{{ $t('Browser') }}</th>
            <th>IP</th>
            <th>{{ $t('Network') }}</th>
            <th>{{ $t('Last activity') }}</th>
            <th><span class="sr-only">{{ $t('Actions') }}</span></th>
          </tr>
        </thead>
        <tbody>
          <tr v-for="s in sessions" :key="s.key">
            <td class="max-w-72 truncate text-xs" :title="s.user_agent ?? undefined">
              {{ s.user_agent || '—' }}
              <span v-if="s.current" class="badge badge-soft badge-success badge-xs ms-1">{{ $t('This session') }}</span>
            </td>
            <td class="font-mono text-xs">{{ s.ip ?? '—' }}</td>
            <td class="text-xs">{{ $t(`network.${s.network}`) }}<span v-if="s.country" class="text-base-content/60"> · {{ s.country }}</span></td>
            <td class="whitespace-nowrap text-xs">{{ new Date(s.last_activity).toLocaleString() }}</td>
            <td class="text-end">
              <button v-if="!s.current" type="button" class="btn btn-text btn-xs btn-square" :aria-label="$t('End session')" :title="$t('End session')" @click="end(s)">
                <LogOut class="size-4" :stroke-width="1.5" />
              </button>
            </td>
          </tr>
          <tr v-if="!sessions.length">
            <td colspan="5" class="text-base-content/60 py-6 text-center">{{ $t('No active sessions.') }}</td>
          </tr>
        </tbody>
      </table>
    </div>
    <button v-if="sessions.some((s) => !s.current)" type="button" class="btn btn-soft btn-error btn-sm mt-3" @click="end()">{{ $t('End all other sessions') }}</button>
  </div>
</template>
