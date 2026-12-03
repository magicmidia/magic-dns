export interface AuthUser {
    id: string;
    name: string;
    email: string;
    roles: string[];
    two_factor_enabled: boolean;
    /** theme, density, home, rows_per_page… (docs/16 C28). */
    preferences?: Record<string, unknown>;
}

export interface ClusterOption {
    id: string;
    name: string;
}

export interface SharedProps {
    /** `organization`…`default_theme`: Settings › Geral (C23); timezone/theme are the defaults of users without their own. */
    app: {
        name: string;
        version: string;
        update?: { version: string; url: string } | null;
        organization?: string;
        environment?: string;
        timezone?: string | null;
        default_theme?: string;
    };
    auth: { user: AuthUser | null; permissions: string[] };
    flash: { success: string | null; error: string | null; status: string | null };
    /** Open (not acknowledged) incidents; null without telemetry.view. */
    openIncidents: number | null;
    /** Global cluster selector (C14); null when signed out. `selected` null = all clusters. */
    clusterFilter: { selected: string | null; options: ClusterOption[] } | null;
    /** Nodes online in the selected cluster (D1); null when signed out (the shell hides it without nodes.view). */
    clusterHealth: { online: number; total: number } | null;
    /** Bell counter (C39); null when signed out. */
    notifications?: { unread: number } | null;
    /** "Report a problem" (C40): the button is hidden without a tracker URL. */
    support?: { issue_tracker: boolean };
    errors: Record<string, string>;
    [key: string]: unknown;
}
