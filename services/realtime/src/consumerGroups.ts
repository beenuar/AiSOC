/**
 * Kafka consumer groups for the realtime service.
 *
 * Kafka divides a topic's partitions among the members of one consumer
 * group. That is right for work that must happen once, and wrong for a
 * broadcast. Every realtime replica used to join `aisoc-realtime-ws`, so with
 * the Helm default of two replicas each saw about half of
 * `aisoc.alerts.fused`, and a browser connected to one replica never received
 * the alerts the other consumed. Graph updates were split the same way.
 *
 * So the two broadcasts consume in a group of their own per replica, and see
 * every message; the mobile push fan-out, which must reach a phone once and
 * not once per replica, keeps one shared group.
 */
import { randomUUID } from 'node:crypto';

export const FUSED_FANOUT_GROUP_BASE = 'aisoc-realtime-ws';
export const GRAPH_FANOUT_GROUP_BASE = 'aisoc-realtime-graph';
/** Shared by every replica: a push notification is sent once per alert. */
export const PUSH_GROUP = 'aisoc-realtime-push';

/** Stable for the life of this process when nothing names the replica. */
const PROCESS_ID = randomUUID().replace(/-/g, '').slice(0, 12);

/**
 * This replica's name: `AISOC_REALTIME_REPLICA_ID`, else `HOSTNAME` (the pod
 * name on Kubernetes, the container id under Compose), else a per-process id.
 * Reduced to the characters a group id should carry.
 */
export function replicaId(env: NodeJS.ProcessEnv = process.env): string {
  const raw = (env.AISOC_REALTIME_REPLICA_ID || env.HOSTNAME || '').trim();
  const cleaned = raw.replace(/[^A-Za-z0-9._-]/g, '-').replace(/-+/g, '-').slice(0, 100);
  return cleaned || PROCESS_ID;
}

/** A group only this replica consumes in, so it receives every message. */
export function fanoutGroupId(base: string, env: NodeJS.ProcessEnv = process.env): string {
  return `${base}-${replicaId(env)}`;
}
