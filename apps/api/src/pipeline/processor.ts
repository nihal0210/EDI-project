import type { EventRow, RepositoryRegistry } from '../db/index.js';

export interface ProcessedEventOutcome {
  processed: boolean;
  edgesTouched: number;
}

export interface EventProcessorHooks {
  onEventProcessed?: (event: EventRow) => Promise<void>;
}

/**
 * Idempotently links graph entities for a single stored event (FR-GRA-1, FR-GRA-2).
 * Reprocessing the same event leaves graph edge counts, timestamps, and event_ids unchanged.
 */
export async function processStoredEvent(
  repos: RepositoryRegistry,
  projectId: string,
  eventRowId: string,
  hooks?: EventProcessorHooks,
): Promise<ProcessedEventOutcome> {
  const event = await repos.events.getEventById(projectId, eventRowId);
  if (!event) {
    return { processed: false, edgesTouched: 0 };
  }

  let edgesTouched = 0;

  if (event.user_id) {
    await repos.graph.upsertEdge({
      project_id: projectId,
      relation: 'MONITORS',
      src_type: 'SERVER',
      src_id: projectId,
      dst_type: 'USER',
      dst_id: event.user_id,
      seen_at: event.ts,
      event_id: event.id,
    });
    edgesTouched += 1;
  }

  if (event.user_id && event.session_id) {
    await repos.graph.upsertEdge({
      project_id: projectId,
      relation: 'HAS_SESSION',
      src_type: 'USER',
      src_id: event.user_id,
      dst_type: 'SESSION',
      dst_id: event.session_id,
      seen_at: event.ts,
      event_id: event.id,
    });
    edgesTouched += 1;
  }

  if (event.user_id && event.device_id) {
    await repos.graph.upsertEdge({
      project_id: projectId,
      relation: 'USES_DEVICE',
      src_type: 'USER',
      src_id: event.user_id,
      dst_type: 'DEVICE',
      dst_id: event.device_id,
      seen_at: event.ts,
      event_id: event.id,
    });
    edgesTouched += 1;
  }

  if (event.session_id && event.ip_id) {
    await repos.graph.upsertEdge({
      project_id: projectId,
      relation: 'BOUND_TO_IP',
      src_type: 'SESSION',
      src_id: event.session_id,
      dst_type: 'IP',
      dst_id: event.ip_id,
      seen_at: event.ts,
      event_id: event.id,
    });
    edgesTouched += 1;
  }

  if (event.user_id && event.ip_id) {
    await repos.graph.upsertEdge({
      project_id: projectId,
      relation: 'OBSERVED_AT',
      src_type: 'USER',
      src_id: event.user_id,
      dst_type: 'IP',
      dst_id: event.ip_id,
      seen_at: event.ts,
      event_id: event.id,
    });
    edgesTouched += 1;
  }

  if (event.resource_id && (event.session_id || event.user_id)) {
    const srcType = event.session_id ? 'SESSION' : 'USER';
    const srcId = event.session_id ?? event.user_id;
    if (srcId) {
      await repos.graph.upsertEdge({
        project_id: projectId,
        relation: 'ACCESSED',
        src_type: srcType,
        src_id: srcId,
        dst_type: 'RESOURCE',
        dst_id: event.resource_id,
        seen_at: event.ts,
        event_id: event.id,
      });
      edgesTouched += 1;
    }
  }

  if (hooks?.onEventProcessed) {
    await hooks.onEventProcessed(event);
  }

  return { processed: true, edgesTouched };
}
