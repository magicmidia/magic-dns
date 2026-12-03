import { mount } from '@vue/test-utils';
import { beforeEach, expect, test, vi } from 'vitest';
import { defineComponent, h } from 'vue';
import { router } from '@/test/inertia';
import Show from './Show.vue';

vi.mock('@inertiajs/vue3', () => import('@/test/inertia'));

beforeEach(() => router.put.mockClear());

const zone = {
    id: 'z1', name: 'example.com.', type: 'native', view: 'default', serial: 2026120301, forwarders: [],
    dnssec_enabled: false, dnssec_algorithm: 13, dnssec_denial: 'nsec', transfer_allow: [], also_notify: [],
    transfer_tsig_key_id: null, tsig_key_id: null, transfer_enabled: false, cluster_ids: [], in_catalog: true,
    zone_class: 'external' as const, visibility: 'external' as const, publish_mode: 'auto' as const, critical: false,
    soa_primary_ns: 'ns1.example.com.', soa_admin_email: 'hostmaster@example.com', soa_refresh: 3600, soa_retry: 600, soa_expire: 604800, soa_minimum: 300,
};
const record = { id: 'r1', name: 'www.example.com.', type: 'A', content: '192.0.2.1', ttl: 300, priority: null, disabled: false, comment: null, ptr: false };

const mountPage = () =>
    mount(Show, {
        attachTo: document.body,
        props: {
            zone, clusters: [], records: [record], recordTypes: ['A', 'AAAA', 'TXT'], defaultTtl: 300, revisions: [], tsigKeys: [], nodeSerial: null,
            replication: { synced: 0, total: 0, lagging: [], last_notify: null, can_sync: false },
            dnssec: {
                enabled: false, ds: [], ds_sha384: [], ds_submitted_at: null, keys: [], external: [],
                policy: { algorithm: 13, key_model: 'ksk_zsk' as const, denial: 'nsec' as const, nsec3_iterations: 0, signature_validity_days: 14, resign_before_days: 3, dnskey_ttl: 3600, publish_cds: false, key_storage: 'database' as const },
            },
            publication: { publish_mode: 'auto' as const, critical: false, manual: false, pending: null, change_request: null },
            updateGrants: [], dynamicUpdateEnabled: true,
            can: { manageRecords: true, manageZone: true },
        },
        global: {
            stubs: {
                AppLayout: defineComponent({ setup: (_, { slots }) => () => h('div', slots.default?.()) }),
                SoaCard: true, DistributionCard: true, DnssecCard: true, TransferCard: true, DynamicUpdateCard: true,
                RevisionHistory: true, ImportDialog: true, DestinationsCard: true, RecordDialog: true,
            },
        },
    });

const editContent = async (wrapper: ReturnType<typeof mountPage>) => {
    await wrapper.find('button[aria-label="Edit content of www"]').trigger('click');
    return wrapper.find('#inline-r1-content');
};

test('Enter saves the new content as one record update', async () => {
    const wrapper = mountPage();
    const input = await editContent(wrapper);
    await input.setValue('192.0.2.7');
    await input.trigger('keydown', { key: 'Enter' });

    expect(router.put).toHaveBeenCalledOnce();
    const [url, body] = router.put.mock.calls[0] as [string, Record<string, unknown>];
    expect(url).toBe('/zones/z1/records/r1');
    expect(body).toMatchObject({ name: 'www', type: 'A', content: '192.0.2.7', ttl: 300 });
    wrapper.unmount();
});

test('invalid content stays in the cell with an error and is not sent', async () => {
    const wrapper = mountPage();
    const input = await editContent(wrapper);
    await input.setValue('not-an-address');
    await input.trigger('keydown', { key: 'Enter' });

    expect(router.put).not.toHaveBeenCalled();
    expect(wrapper.find('[role="alert"]').text()).toBe('Invalid content for A.');
    wrapper.unmount();
});

test('a server validation error is shown in the cell', async () => {
    const wrapper = mountPage();
    const input = await editContent(wrapper);
    await input.setValue('192.0.2.8');
    await input.trigger('keydown', { key: 'Enter' });
    (router.put.mock.calls[0][2] as { onError: (e: Record<string, string>) => void }).onError({ content: 'Duplicate record.' });
    await wrapper.vm.$nextTick();

    expect(wrapper.find('#inline-r1-content').exists()).toBe(true);
    expect(wrapper.find('[role="alert"]').text()).toBe('Duplicate record.');
    wrapper.unmount();
});

test('Esc cancels without saving; TTL must be a whole number', async () => {
    const wrapper = mountPage();
    const input = await editContent(wrapper);
    await input.trigger('keydown', { key: 'Escape' });
    expect(wrapper.find('#inline-r1-content').exists()).toBe(false);

    await wrapper.find('button[aria-label="Edit TTL of www"]').trigger('click');
    const ttl = wrapper.find('#inline-r1-ttl');
    await ttl.setValue('-5');
    await ttl.trigger('keydown', { key: 'Enter' });
    expect(router.put).not.toHaveBeenCalled();
    expect(wrapper.find('[role="alert"]').text()).toBe('Enter a TTL in seconds.');
    wrapper.unmount();
});
