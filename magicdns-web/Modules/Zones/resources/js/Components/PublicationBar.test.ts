import { mount } from '@vue/test-utils';
import { expect, test, vi } from 'vitest';
import PublicationBar, { type Publication } from './PublicationBar.vue';

vi.mock('@inertiajs/vue3', () => import('@/test/inertia'));

const diff = (added: number, removed: number, changed: number) => ({ records: [], soa: [], settings: [], summary: { added, removed, changed } });
const publication = (over: Partial<Publication> = {}): Publication => ({
    publish_mode: 'manual', critical: false, manual: true, pending: diff(2, 1, 0), change_request: null, ...over,
});
const render = (pub: Publication, userId = 'u1', canDecide = true) =>
    mount(PublicationBar, { props: { zoneId: 'z1', zoneName: 'example.com.', publication: pub, userId, canPublish: true, canDecide } });
const buttons = (wrapper: ReturnType<typeof render>) => wrapper.findAll('button').map((b) => b.text());

test('manual zone with drafts shows the count, Publish and Discard; nothing without drafts', () => {
    const wrapper = render(publication());
    expect(wrapper.text()).toContain('3 pending changes');
    expect(buttons(wrapper)).toEqual(['Discard', 'Publish']);

    expect(render(publication({ pending: diff(0, 0, 0) })).text()).toBe('');
});

test('critical zone: publishing requests approval; the author only withdraws, another user approves', () => {
    const request = { id: 'cr1', status: 'pending', requested_by: 'u1', comment: null, diff: diff(1, 0, 0), decided_by: null, decided_at: null, created_at: null };
    const critical = publication({ critical: true, pending: diff(0, 0, 1), change_request: request });

    const author = render(critical, 'u1');
    expect(buttons(author)).toContain('Withdraw request');
    expect(buttons(author)).not.toContain('Approve and publish');
    expect(buttons(author)).toContain('Request approval');

    const reviewer = render(critical, 'u2');
    expect(buttons(reviewer)).toContain('Approve and publish');
    expect(render(critical, 'u2', false).text()).toContain('Another user with rights on this zone must approve it.');
});
