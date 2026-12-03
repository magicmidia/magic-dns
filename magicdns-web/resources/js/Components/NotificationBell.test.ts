import { flushPromises, mount } from '@vue/test-utils';
import { beforeEach, expect, test, vi } from 'vitest';
import NotificationBell from './NotificationBell.vue';

vi.mock('@inertiajs/vue3', async () => ({
    ...(await import('@/test/inertia')),
    usePage: () => ({ props: { notifications: { unread: 2 }, auth: { user: null }, flash: {}, errors: {} }, url: '/' }),
}));

const item = (id: string, read = false) => ({ id, event: 'test', title: id, body: '', url: null, severity: 'info', read_at: read ? '2026-01-01T00:00:00Z' : null, created_at: null });

beforeEach(() => {
    window.axios = {
        get: vi.fn().mockResolvedValue({ data: { data: [item('a'), item('b'), item('c', true)], next_cursor: null, unread: 2 } }),
        post: vi.fn().mockResolvedValue({ status: 204 }),
    } as never;
});

const openBell = async () => {
    const wrapper = mount(NotificationBell);
    await wrapper.find('button').trigger('click');
    await flushPromises();
    return wrapper;
};

test('marking one read lowers the counter once and posts it', async () => {
    const wrapper = await openBell();
    const vm = wrapper.vm as unknown as { unread: number; items: ReturnType<typeof item>[]; markRead: (i: unknown) => void };
    vm.markRead(vm.items[0]);
    vm.markRead(vm.items[0]);
    vm.markRead(vm.items[2]);
    expect(vm.unread).toBe(1);
    expect(window.axios.post).toHaveBeenCalledTimes(1);
    expect(window.axios.post).toHaveBeenCalledWith('/notifications/a/read');
});

test('mark all clears the counter; a live notification raises it and shows on top', async () => {
    const wrapper = await openBell();
    const vm = wrapper.vm as unknown as { unread: number; items: ReturnType<typeof item>[]; markAll: () => void; receive: (p: unknown) => void };
    vm.markAll();
    expect(vm.unread).toBe(0);
    expect(vm.items.every((i) => i.read_at)).toBe(true);
    vm.receive(item('new'));
    await wrapper.vm.$nextTick();
    expect(vm.unread).toBe(1);
    expect(vm.items[0].id).toBe('new');
    expect(wrapper.find('[data-test="unread"]').text()).toBe('1');
});
