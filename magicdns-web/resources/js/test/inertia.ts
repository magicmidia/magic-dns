import { vi } from 'vitest';
import { defineComponent, h, reactive } from 'vue';

/**
 * Minimal `@inertiajs/vue3` for component tests: `vi.mock('@inertiajs/vue3', () => import('@/test/inertia'))`.
 * Visits go to the `router` spies; form submissions to `submitted(method, url, data, options)` — call
 * `options.onSuccess()` / `options.onError()` from the test to play the server's answer.
 */
export const router = { get: vi.fn(), post: vi.fn(), put: vi.fn(), delete: vi.fn(), reload: vi.fn(), visit: vi.fn(), on: vi.fn() };

type Options = { onSuccess?: () => void; onError?: (errors: Record<string, string>) => void; [key: string]: unknown };
export const submitted = vi.fn<(method: string, url: string, data: unknown, options: Options) => void>();

export function useForm<T extends Record<string, unknown>>(initial: T) {
    const keys = Object.keys(initial);
    let defaults: Record<string, unknown> = structuredClone(initial);
    let transform = (data: Record<string, unknown>): unknown => data;
    const data = () => Object.fromEntries(keys.map((key) => [key, (form as Record<string, unknown>)[key]]));
    const submit = (method: string) => (url: string, options: Options = {}) => submitted(method, url, transform(data()), options);
    const form = reactive({
        ...structuredClone(initial),
        errors: {} as Record<string, string>,
        processing: false,
        transform(fn: (data: Record<string, unknown>) => unknown) {
            transform = fn;
            return form;
        },
        reset() {
            Object.assign(form, structuredClone(defaults));
        },
        defaults(values?: Record<string, unknown>) {
            defaults = structuredClone(values ?? data());
        },
        clearErrors() {
            form.errors = {};
        },
        post: submit('post'),
        put: submit('put'),
        delete: submit('delete'),
    });
    return form as unknown as T & typeof form;
}

export const usePage = () => ({ props: { flash: {}, errors: {} }, url: '/' });
export const usePoll = () => ({ start: vi.fn(), stop: vi.fn() });
export const Head = defineComponent({ render: () => null });
export const Link = defineComponent({ props: { href: { type: String, default: '' } }, setup: (props, { slots }) => () => h('a', { href: props.href }, slots.default?.()) });
