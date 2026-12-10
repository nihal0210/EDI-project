import type { EventRow, RepositoryRegistry } from '../db/index.js';
import type { DetectionEngine } from '../detection/engine.js';
import type { GraphService } from '../graph/service.js';
import { computeSuggestedAction } from './suggestedAction.js';
import { selectWebhookEventType, type WebhookDispatcher } from './webhooks.js';
import type { RealtimeHub } from './websocket.js';

export interface ResponseCoordinatorDeps {
  repos: RepositoryRegistry;
  detectionEngine: DetectionEngine;
  graphService: GraphService;
  realtimeHub?: RealtimeHub;
  webhookDispatcher?: WebhookDispatcher;
}

/**
 * Coordinates post-graph detection, WebSocket broadcasting, and signed webhook dispatch.
 */
export class ResponseCoordinator {
  public constructor(private readonly deps: ResponseCoordinatorDeps) {}

  public async handleProcessedEvent(event: EventRow): Promise<void> {
    const outcome = await this.deps.detectionEngine.processEvent(event);
    const projectId = event.project_id;

    if (this.deps.realtimeHub) {
      if (outcome.externalUid && outcome.risk) {
        this.deps.realtimeHub.broadcast(projectId, {
          type: 'risk_update',
          project_id: projectId,
          user: outcome.externalUid,
          score: outcome.risk.score,
          status: outcome.risk.status,
          reasons: outcome.risk.reasons,
        });
      }

      if (outcome.createdAlert) {
        this.deps.realtimeHub.broadcast(projectId, {
          type: 'alert_created',
          project_id: projectId,
          alert: outcome.createdAlert,
        });
      }

      if (this.deps.realtimeHub.getConnectedCount(projectId) > 0 && outcome.externalUid) {
        const snapshot = await this.deps.graphService.getGraph(projectId, {
          user: outcome.externalUid,
          depth: 1,
        });
        this.deps.realtimeHub.broadcast(projectId, {
          type: 'graph_update',
          project_id: projectId,
          nodes: snapshot.nodes,
          edges: snapshot.edges,
        });
      }
    }

    if (
      this.deps.webhookDispatcher &&
      outcome.createdAlert &&
      outcome.risk &&
      outcome.externalUid
    ) {
      const project = await this.deps.repos.projects.getProjectById(projectId);
      if (!project?.settings.webhooks_enabled) return;

      const eventType = selectWebhookEventType(
        outcome.emittedSignals,
        outcome.previousStatus ?? 'ACTIVE',
        outcome.risk.status,
      );
      if (!eventType) return;

      const allSignals = event.user_id
        ? await this.deps.repos.detection.listSignals(projectId, event.user_id)
        : [];
      const suggestedAction = computeSuggestedAction(outcome.risk.score, allSignals, event.ts);

      await this.deps.webhookDispatcher.dispatchAlert({
        projectId,
        eventType,
        externalUid: outcome.externalUid,
        alert: outcome.createdAlert,
        risk: {
          score: outcome.risk.score,
          status: outcome.risk.status,
          reasons: outcome.risk.reasons,
        },
        suggestedAction,
      });
    }
  }
}
