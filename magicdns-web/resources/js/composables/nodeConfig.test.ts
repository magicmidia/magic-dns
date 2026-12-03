import { expect, test } from 'vitest';
import { scopeStates, type ScopeNode } from './nodeConfig';

test('scopeStates counts the states of the nodes a scope reaches', () => {
    const nodes: ScopeNode[] = [
        { id: 'n1', name: 'a', cluster_id: 'c1', state: 'applied' },
        { id: 'n2', name: 'b', cluster_id: 'c1', state: 'pending' },
        { id: 'n3', name: 'c', cluster_id: null, state: 'applied' },
    ];
    expect(scopeStates(nodes, 'global')).toEqual({ applied: 2, pending: 1 });
    expect(scopeStates(nodes, 'cluster:c1')).toEqual({ applied: 1, pending: 1 });
    expect(scopeStates(nodes, 'node:n3')).toEqual({ applied: 1 });
    expect(scopeStates(nodes, 'cluster:none')).toEqual({});
});
