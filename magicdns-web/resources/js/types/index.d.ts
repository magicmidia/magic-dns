export interface AuthUser {
    id: string;
    name: string;
    email: string;
    roles: string[];
    two_factor_enabled: boolean;
}

export interface SharedProps {
    app: { name: string; version: string };
    auth: { user: AuthUser | null; permissions: string[] };
    flash: { success: string | null; status: string | null };
    errors: Record<string, string>;
    [key: string]: unknown;
}
