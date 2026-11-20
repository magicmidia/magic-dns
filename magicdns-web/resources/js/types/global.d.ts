import type { AxiosStatic } from 'axios';

declare global {
    interface Window {
        axios: AxiosStatic;
    }
}

declare module 'vue' {
    interface ComponentCustomProperties {
        $t: (key: string, replacements?: Record<string, string | number>) => string;
    }
}

export {};
