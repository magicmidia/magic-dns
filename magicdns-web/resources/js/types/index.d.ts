export interface AuthUser {
    id: string;
    name: string;
    email: string;
    roles: string[];
    two_factor_enabled: boolean;
}

export interface ClusterOption {
    id: string;
    name: string;
}

export interface SharedProps {
    app: { name: string; version: string };
    auth: { user: AuthUser | null; permissions: string[] };
    flash: { success: string | null; status: string | null };
    /** Open (not acknowledged) incidents; null without telemetry.view. */
    openIncidents: number | null;
    /** Global cluster selector (C14); null when signed out. `selected` null = all clusters. */
    clusterFilter: { selected: string | null; options: ClusterOption[] } | null;
    /** Nodes online in the selected cluster (D1); null when signed out (the shell hides it without nodes.view). */
    clusterHealth: { online: number; total: number } | null;
    errors: Record<string, string>;
    [key: string]: unknown;
}
