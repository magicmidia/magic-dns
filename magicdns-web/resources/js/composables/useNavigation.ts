import { usePage } from '@inertiajs/vue3';
import {
    Bell, BookOpen, FileKey2, FileText, History, KeyRound, KeySquare, Layers, LayoutDashboard, LockKeyhole, ListFilter, Network, Plug, Puzzle,
    Regex, ScrollText, Settings, Share2, ShieldBan, Siren, UserRound, Users, UsersRound,
} from 'lucide-vue-next';
import { computed, type Component } from 'vue';
import { useAuth } from '@/composables/useAuth';
import type { SharedProps } from '@/types';

export interface NavItem {
    label: string;
    href: string;
    icon: Component;
    badge?: number;
    /** Plain page (not Inertia): full navigation. */
    external?: boolean;
}

export interface NavGroup {
    label: string;
    items: NavItem[];
}

/**
 * Sidebar groups (blueprint §4.2) and the extra pages only the Command Palette lists; both filtered by the
 * permissions shared via Inertia (server routes enforce them anyway).
 */
export function useNavigation() {
    const page = usePage<SharedProps>();
    const { can } = useAuth();
    const openIncidents = computed(() => page.props.openIncidents ?? 0);

    const groups = computed<NavGroup[]>(() =>
        [
            {
                label: 'Operation',
                items: [
                    { label: 'Overview', href: '/', icon: LayoutDashboard, show: true },
                    { label: 'Topology & Replication', href: '/topology', icon: Share2, show: can('nodes.view') },
                    { label: 'Incident Center', href: '/incidents', icon: Siren, show: can('telemetry.view'), badge: openIncidents.value },
                    { label: 'Query Logs', href: '/logs', icon: ScrollText, show: can('telemetry.view') },
                ],
            },
            {
                label: 'DNS & Network',
                items: [
                    { label: 'Zones & Records', href: '/zones', icon: Network, show: can('zones.view') },
                    { label: 'Views', href: '/views', icon: Layers, show: can('zones.view') },
                    { label: 'DNSSEC & Keys', href: '/settings/dnssec', icon: FileKey2, show: can('settings.manage') },
                    { label: 'Nodes & Drivers', href: '/drivers', icon: Plug, show: can('nodes.view') },
                ],
            },
            {
                label: 'Security & Filters',
                items: [
                    { label: 'Blocklists', href: '/filtering/blocklists', icon: ShieldBan, show: can('filtering.view') },
                    { label: 'Policies & Clients', href: '/filtering/policies', icon: ListFilter, show: can('filtering.view') },
                    { label: 'Custom Rules', href: '/filtering/rules', icon: Regex, show: can('filtering.view') },
                    { label: 'TSIG Keys', href: '/security/tsig-keys', icon: KeyRound, show: can('security.manage') },
                    { label: 'TLS Certificates', href: '/security/certificates', icon: LockKeyhole, show: can('security.manage') },
                ],
            },
            {
                label: 'System',
                items: [
                    { label: 'System logs', href: '/system-logs', icon: FileText, show: can('logs.system.view') },
                    { label: 'Audit', href: '/audit', icon: History, show: can('users.manage') },
                    { label: 'Users & Access', href: '/users', icon: Users, show: can('users.manage') },
                    { label: 'Teams', href: '/teams', icon: UsersRound, show: can('users.manage') },
                    { label: 'API tokens', href: '/profile#api-tokens', icon: KeySquare, show: true },
                    { label: 'Integrations & APIs', href: '/integrations', icon: Puzzle, show: can('settings.manage') },
                    { label: 'Settings', href: '/settings', icon: Settings, show: can('settings.manage') },
                ],
            },
        ]
            .map((g) => ({ label: g.label, items: g.items.filter((i) => i.show).map(({ show: _show, ...item }) => item) }))
            .filter((g) => g.items.length),
    );

    /** Every reachable page: sidebar items plus pages linked from elsewhere (profile, alerting, API docs). */
    const pages = computed<NavItem[]>(() => [
        ...groups.value.flatMap((g) => g.items),
        ...(can('notifications.manage') ? [{ label: 'Alerting', href: '/alerting', icon: Bell }] : []),
        { label: 'My profile', href: '/profile', icon: UserRound },
        { label: 'API documentation', href: '/docs/api', icon: BookOpen, external: true },
    ]);

    return { groups, pages };
}

/** Pages filtered by the global cluster selector (Q5); elsewhere the selector shows dimmed. */
export const CLUSTER_SCOPED_PATHS = ['/', '/logs', '/incidents', '/topology'];
