/**
 * Every realtime replica must see every fused alert and graph update, and a
 * push notification must go out once. Kafka splits a topic among one group's
 * members, so the broadcasts need a group per replica and push needs one
 * shared group. Before this, every replica joined `aisoc-realtime-ws` and a
 * browser on one replica missed the alerts the other consumed.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';

import {
  FUSED_FANOUT_GROUP_BASE,
  GRAPH_FANOUT_GROUP_BASE,
  PUSH_GROUP,
  fanoutGroupId,
  replicaId,
} from '../src/consumerGroups';

test('two replicas get two broadcast groups', () => {
  const a = fanoutGroupId(FUSED_FANOUT_GROUP_BASE, { HOSTNAME: 'aisoc-realtime-7d9f-abcde' });
  const b = fanoutGroupId(FUSED_FANOUT_GROUP_BASE, { HOSTNAME: 'aisoc-realtime-7d9f-fghij' });
  assert.notEqual(a, b);
  assert.ok(a.startsWith(`${FUSED_FANOUT_GROUP_BASE}-`));
});

test('an explicit replica id wins, and is reduced to safe characters', () => {
  assert.equal(replicaId({ AISOC_REALTIME_REPLICA_ID: 'zone a/1', HOSTNAME: 'ignored' }), 'zone-a-1');
});

test('with nothing to name the replica, the process still gets a group of its own', () => {
  const id = replicaId({});
  assert.match(id, /^[0-9a-f]{12}$/);
  assert.equal(replicaId({}), id, 'stable for the life of the process');
});

test('the service wires broadcasts per replica and push to one shared group', () => {
  const source = readFileSync(join(__dirname, '..', 'src', 'index.ts'), 'utf8');
  const groups = [...source.matchAll(/kafka\.consumer\(\{\s*groupId(?::\s*([^}]+?))?\s*\}\)/g)].map((m) => (m[1] ?? 'groupId').trim());
  assert.deepEqual(groups.sort(), ['PUSH_GROUP', 'groupId', 'groupId'].sort());
  assert.match(source, /const groupId = fanoutGroupId\(FUSED_FANOUT_GROUP_BASE\)/);
  assert.match(source, /const groupId = fanoutGroupId\(GRAPH_FANOUT_GROUP_BASE\)/);
  assert.doesNotMatch(source, /groupId:\s*'aisoc-realtime-(ws|graph)'/, 'a fixed broadcast group splits the stream between replicas');
  assert.equal(PUSH_GROUP, 'aisoc-realtime-push');
  assert.notEqual(GRAPH_FANOUT_GROUP_BASE, FUSED_FANOUT_GROUP_BASE);
});
