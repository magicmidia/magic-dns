import type { AxiosStatic } from 'axios';

/** The part of Laravel Echo (Reverb) the pages use; absent until echo.js loads it, or when Reverb is not configured. */
export interface EchoLike {
    private(channel: string): {
        listen(event: string, callback: (payload: unknown) => void): unknown;
        listenToAll(callback: (event: string, payload: unknown) => void): unknown;
    };
    leave(channel: string): void;
    connector: { pusher: { connection: { state: string; bind(event: string, callback: (states: { current: string }) => void): void } } };
}

declare global {
    interface Window {
        axios: AxiosStatic;
        Echo?: EchoLike;
    }
}

declare module 'vue' {
    interface ComponentCustomProperties {
        $t: (key: string, replacements?: Record<string, string | number>) => string;
    }
}

export {};
