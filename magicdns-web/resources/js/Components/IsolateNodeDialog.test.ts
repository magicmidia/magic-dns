import { mount } from '@vue/test-utils';
import { beforeEach, expect, test, vi } from 'vitest';
import { submitted } from '@/test/inertia';
import IsolateNodeDialog from './IsolateNodeDialog.vue';

vi.mock('@inertiajs/vue3', () => import('@/test/inertia'));

beforeEach(() => submitted.mockClear());

const open = async () => {
    const wrapper = mount(IsolateNodeDialog, { props: { url: '/nodes/n1/isolate', name: 'ns1.edge' }, attachTo: document.body });
    (wrapper.vm as unknown as { open: () => void }).open();
    await wrapper.vm.$nextTick();
    return wrapper;
};

test('sends the trimmed reason and closes on success', async () => {
    const wrapper = await open();
    const dialog = wrapper.find('dialog').element as HTMLDialogElement;
    expect(dialog.open).toBe(true);
    expect(wrapper.text()).toContain('Isolate ns1.edge?');

    await wrapper.find('textarea').setValue('  kernel upgrade  ');
    await wrapper.find('form').trigger('submit');

    expect(submitted).toHaveBeenCalledOnce();
    const [method, url, data, options] = submitted.mock.calls[0];
    expect([method, url, data]).toEqual(['post', '/nodes/n1/isolate', { reason: 'kernel upgrade' }]);
    options.onSuccess?.();
    expect(dialog.open).toBe(false);
    wrapper.unmount();
});

test('a blank reason is sent as null and the form starts empty again', async () => {
    const wrapper = await open();
    await wrapper.find('textarea').setValue('   ');
    await wrapper.find('form').trigger('submit');
    expect(submitted.mock.calls[0][2]).toEqual({ reason: null });

    await wrapper.find('textarea').setValue('left over');
    (wrapper.vm as unknown as { open: () => void }).open();
    await wrapper.vm.$nextTick();
    expect((wrapper.find('textarea').element as HTMLTextAreaElement).value).toBe('');
    wrapper.unmount();
});
