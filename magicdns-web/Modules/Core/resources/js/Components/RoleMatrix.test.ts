import { mount } from '@vue/test-utils';
import { beforeEach, expect, test, vi } from 'vitest';
import { router } from '@/test/inertia';
import RoleMatrix from './RoleMatrix.vue';

vi.mock('@inertiajs/vue3', () => import('@/test/inertia'));

beforeEach(() => {
    router.put.mockClear();
    vi.stubGlobal('confirm', vi.fn(() => true));
});

const mountMatrix = () =>
    mount(RoleMatrix, {
        props: {
            catalog: ['zones.view', 'zones.manage', 'audit.view'],
            roles: [
                { name: 'admin', permissions: ['zones.view', 'zones.manage', 'audit.view'], users_count: 1, editable: false },
                { name: 'auditor', permissions: ['zones.view', 'audit.view'], users_count: 0, editable: true },
            ],
        },
    });
const cell = (wrapper: ReturnType<typeof mountMatrix>, role: string, permission: string) =>
    wrapper.find(`input[data-role="${role}"][data-permission="${permission}"]`);

test('admin is read-only', () => {
    const wrapper = mountMatrix();
    expect(cell(wrapper, 'admin', 'zones.manage').attributes('disabled')).toBeDefined();
    expect(cell(wrapper, 'auditor', 'zones.manage').attributes('disabled')).toBeUndefined();
});

test('saves the whole permission list of the edited role', async () => {
    const wrapper = mountMatrix();
    expect(wrapper.find('[data-save="auditor"]').exists()).toBe(false);

    await cell(wrapper, 'auditor', 'zones.manage').trigger('change');
    await cell(wrapper, 'auditor', 'audit.view').trigger('change');
    await wrapper.find('[data-save="auditor"]').trigger('click');

    expect(router.put).toHaveBeenCalledOnce();
    const [url, body] = router.put.mock.calls[0];
    expect(url).toBe('/roles/auditor/permissions');
    expect([...(body as { permissions: string[] }).permissions].sort()).toEqual(['zones.manage', 'zones.view']);
});

test('asks before saving and keeps the draft when cancelled', async () => {
    vi.stubGlobal('confirm', vi.fn(() => false));
    const wrapper = mountMatrix();
    await cell(wrapper, 'auditor', 'zones.manage').trigger('change');
    await wrapper.find('[data-save="auditor"]').trigger('click');

    expect(confirm).toHaveBeenCalledOnce();
    expect(router.put).not.toHaveBeenCalled();
    expect(wrapper.find('[data-save="auditor"]').exists()).toBe(true);
});

test('shows the server error of a rejected save', async () => {
    const wrapper = mountMatrix();
    await cell(wrapper, 'auditor', 'zones.manage').trigger('change');
    await wrapper.find('[data-save="auditor"]').trigger('click');
    const options = router.put.mock.calls[0][2] as { onError: (e: Record<string, string>) => void };
    options.onError({ role: 'The administrator role cannot be changed.' });
    await wrapper.vm.$nextTick();
    expect(wrapper.find('[role="alert"]').text()).toBe('The administrator role cannot be changed.');
});
