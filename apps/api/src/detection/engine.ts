import type { RiskStatus } from '@watchtower/shared';
import type { AlertRow, EventRow, RepositoryRegistry } from '../db/index.js';
import type { MlScorerClient } from '../ml/client.js';
import { AccountSharingDetector } from './accountSharing.js';
import { BaselineDetector, updateBaselinesForEvent } from './baselines.js';
import { computeBlastRadiusEvidence, GraphAnalyticsDetector } from './graphAnalytics.js';
import { computeUserRisk, severityFromRiskAndSignal, type RiskEvaluation } from './risk.js';
import { createPhase5Rules } from './rules.js';
import { ScrapingDetector } from './scraping.js';
import { createDetectorContext, type CandidateSignal, type Detector } from './types.js';

export function createDefaultDetectors(): Detector[] {
  return [
    ...createPhase5Rules(),
    new AccountSharingDetector(),
    new ScrapingDetector(),
    new BaselineDetector(),
    new GraphAnalyticsDetector(),
  ];
}

export interface DetectionOutcome {
  emittedSignals: CandidateSignal[];
  risk: RiskEvaluation | null;
  alertCreated: boolean;
  createdAlert: AlertRow | null;
  previousStatus: RiskStatus | null;
  externalUid: string | null;
  mlAvailable?: boolean;
  mlUnavailableReason?: string;
}

export class DetectionEngine {
  private readonly detectors: Detector[];

  public constructor(
    private readonly repos: RepositoryRegistry,
    detectors?: Detector[],
    private readonly mlClient?: MlScorerClient,
  ) {
    this.detectors = detectors ?? createDefaultDetectors();
  }

  private async isSuppressed(
    projectId: string,
    targetUserId: string | null,
    candidate: CandidateSignal,
    asOf: Date,
  ): Promise<boolean> {
    if (candidate.suppress_seconds <= 0) return false;
    const existing = targetUserId
      ? await this.repos.detection.listSignals(projectId, targetUserId)
      : await this.repos.detection.listSignals(projectId);
    const windowMs = candidate.suppress_seconds * 1000;
    const asOfMs = asOf.getTime();
    const targetEntityType = candidate.entity_type ?? 'USER';
    const targetEntityId = candidate.entity_id ?? targetUserId;

    const activeMatching = existing.filter((sig) => {
      if (sig.detector !== candidate.detector || sig.signal_type !== candidate.signal_type) {
        return false;
      }
      if (
        !targetUserId &&
        (sig.entity_type !== targetEntityType || sig.entity_id !== targetEntityId)
      ) {
        return false;
      }
      const diffMs = asOfMs - sig.created_at.getTime();
      return diffMs >= 0 && diffMs < windowMs;
    });

    if (activeMatching.length === 0) return false;

    if (candidate.reemit_if_delta_at_least !== undefined) {
      const latest = activeMatching.sort(
        (a, b) => b.created_at.getTime() - a.created_at.getTime(),
      )[0];
      if (
        latest &&
        candidate.probability - latest.probability >= candidate.reemit_if_delta_at_least
      ) {
        return false;
      }
    }

    return true;
  }

  public async processEvent(event: EventRow): Promise<DetectionOutcome> {
    const project = await this.repos.projects.getProjectById(event.project_id);
    if (!project) {
      return {
        emittedSignals: [],
        risk: null,
        alertCreated: false,
        createdAlert: null,
        previousStatus: null,
        externalUid: null,
      };
    }

    const ctx = createDetectorContext(this.repos, project.id, event, project.settings);
    const candidates: CandidateSignal[] = [];

    for (const detector of this.detectors) {
      const found = await detector.evaluate(ctx);
      candidates.push(...found);
    }

    let mlAvailable: boolean | undefined;
    let mlUnavailableReason: string | undefined;

    if (this.mlClient && event.user_id && event.session_id) {
      const [recentEvents, ipMap, allResources] = await Promise.all([
        ctx.listUserEventsInWindow(86_400, event.ts),
        ctx.listProjectIps(),
        this.repos.entities.listResources(project.id),
      ]);
      const resMap = new Map(allResources.map((r) => [r.id, r]));
      const sessionEvents = recentEvents
        .filter((ev) => ev.session_id === event.session_id)
        .map((ev) => ({
          type: ev.type,
          timestamp: ev.ts.toISOString(),
          resource: ev.resource_id ? (resMap.get(ev.resource_id)?.name ?? null) : null,
          ip_hash: ev.ip_id ? (ipMap.get(ev.ip_id)?.ip_hash ?? null) : null,
          status: ev.status,
          meta: ev.meta,
        }));

      const mlRes = await this.mlClient.scoreSession({
        projectId: project.id,
        events: sessionEvents,
      });

      mlAvailable = mlRes.available;
      mlUnavailableReason = mlRes.unavailableReason;

      if (mlRes.available) {
        for (const sig of mlRes.signals) {
          candidates.push({
            detector: sig.detector,
            signal_type: sig.signal_type,
            probability: sig.probability,
            evidence: sig.evidence,
            suppress_seconds: 300,
            summary: sig.summary,
          });
        }
      }
    }

    const emittedSignals: CandidateSignal[] = [];
    const maxAgeMinutes = project.settings.thresholds.signal_max_age_minutes;
    const expiresAt = new Date(event.ts.getTime() + maxAgeMinutes * 60_000);

    const extraAffectedUsers = new Set<string>();
    for (const candidate of candidates) {
      const targetUserId =
        candidate.target_user_id !== undefined ? candidate.target_user_id : event.user_id;

      const suppressed = await this.isSuppressed(project.id, targetUserId, candidate, event.ts);
      if (suppressed) continue;

      await this.repos.detection.insertSignal({
        project_id: project.id,
        user_id: targetUserId,
        entity_type: candidate.entity_type ?? 'USER',
        entity_id: candidate.entity_id ?? targetUserId,
        detector: candidate.detector,
        signal_type: candidate.signal_type,
        probability: candidate.probability,
        created_at: event.ts,
        expires_at: expiresAt,
        evidence: {
          ...candidate.evidence,
          summary: candidate.summary,
        },
      });
      emittedSignals.push(candidate);
      if (targetUserId && targetUserId !== event.user_id) {
        extraAffectedUsers.add(targetUserId);
      }
    }

    // Update rolling user and project baselines AFTER evaluating against prior state
    await updateBaselinesForEvent(this.repos, project.id, event);

    // Recompute risk for any other users targeted by IP-level rules (e.g. G1 credential stuffing)
    for (const affectedUid of extraAffectedUsers) {
      const activeForOther = await this.repos.detection.listActiveSignals(
        project.id,
        affectedUid,
        event.ts,
        maxAgeMinutes,
      );
      const otherRisk = computeUserRisk(activeForOther, event.ts, {
        halfLifeMinutes: project.settings.thresholds.risk_half_life_minutes,
        maxAgeMinutes,
      });
      await this.repos.detection.insertRiskSnapshot({
        project_id: project.id,
        user_id: affectedUid,
        ts: event.ts,
        score: otherRisk.score,
        status: otherRisk.status,
        reasons: otherRisk.reasons,
      });
      await this.repos.entities.updateMonitoredUserRisk(
        project.id,
        affectedUid,
        otherRisk.score,
        otherRisk.status,
      );
    }

    if (!event.user_id) {
      let ipAlert: AlertRow | null = null;
      if (emittedSignals.length > 0) {
        const topSignal = emittedSignals.reduce((best, cur) =>
          cur.probability > best.probability ? cur : best,
        );
        const pseudoScore = Math.round(topSignal.probability * 100);
        const severity = severityFromRiskAndSignal(pseudoScore, topSignal.probability);
        ipAlert = await this.repos.detection.createAlert({
          project_id: project.id,
          user_id: null,
          rule_or_detector: topSignal.detector,
          severity,
          title: topSignal.summary,
          reasons: [
            {
              signal: topSignal.signal_type,
              detector: topSignal.detector,
              probability: topSignal.probability,
              decayed_probability: topSignal.probability,
              summary: topSignal.summary,
              evidence: topSignal.evidence,
            },
          ],
          state: 'open',
          created_at: event.ts,
        });
      }
      return {
        emittedSignals,
        risk: null,
        alertCreated: ipAlert !== null,
        createdAlert: ipAlert,
        previousStatus: null,
        externalUid: null,
      };
    }

    const userBefore = await this.repos.entities.getMonitoredUserById(project.id, event.user_id);
    const previousStatus = userBefore?.current_status ?? 'ACTIVE';
    const externalUid = userBefore?.external_uid ?? null;

    const activeSignals = await this.repos.detection.listActiveSignals(
      project.id,
      event.user_id,
      event.ts,
      maxAgeMinutes,
    );
    const risk = computeUserRisk(activeSignals, event.ts, {
      halfLifeMinutes: project.settings.thresholds.risk_half_life_minutes,
      maxAgeMinutes,
    });

    const snapshotReasons = risk.reasons.map((r) => ({ ...r }));
    if (mlAvailable === false) {
      if (snapshotReasons[0]) {
        snapshotReasons[0] = {
          ...snapshotReasons[0],
          evidence: {
            ...(snapshotReasons[0].evidence ?? {}),
            ml_status: 'unavailable',
            ml_error: mlUnavailableReason ?? 'ML service unreachable',
          },
        };
      } else {
        snapshotReasons.push({
          signal: 'ml_service_unavailable',
          detector: 'ml_client',
          probability: 0,
          decayed_probability: 0,
          summary: `ML service unavailable (${mlUnavailableReason ?? 'unreachable'}); rule and baseline detectors active`,
          evidence: {
            ml_status: 'unavailable',
            ml_error: mlUnavailableReason ?? 'ML service unreachable',
          },
        });
      }
    }

    await this.repos.detection.insertRiskSnapshot({
      project_id: project.id,
      user_id: event.user_id,
      ts: event.ts,
      score: risk.score,
      status: risk.status,
      reasons: snapshotReasons,
    });
    await this.repos.entities.updateMonitoredUserRisk(
      project.id,
      event.user_id,
      risk.score,
      risk.status,
    );

    let alertCreated = false;
    let createdAlert: AlertRow | null = null;
    if (emittedSignals.length > 0) {
      const topSignal = emittedSignals.reduce((best, cur) =>
        cur.probability > best.probability ? cur : best,
      );
      const severity = severityFromRiskAndSignal(risk.score, topSignal.probability);
      const alertReasons = risk.reasons.map((r) => ({ ...r }));
      if (risk.status === 'CRITICAL' && alertReasons[0]) {
        const blastRadius = await computeBlastRadiusEvidence(
          this.repos,
          project.id,
          event.user_id,
          event.ts,
        );
        alertReasons[0] = {
          ...alertReasons[0],
          evidence: { blast_radius: blastRadius },
        };
      }
      createdAlert = await this.repos.detection.createAlert({
        project_id: project.id,
        user_id: event.user_id,
        rule_or_detector: topSignal.detector,
        severity,
        title: topSignal.summary,
        reasons: alertReasons,
        state: 'open',
        created_at: event.ts,
      });
      alertCreated = true;
    }

    return {
      emittedSignals,
      risk,
      alertCreated,
      createdAlert,
      previousStatus,
      externalUid,
      mlAvailable,
      mlUnavailableReason,
    };
  }

  /**
   * Re-evaluates all monitored users with non-zero current_risk at `now` so signal decay updates scores without new events.
   */
  public async runDecayTick(now: Date = new Date()): Promise<number> {
    const projects = await this.repos.projects.listProjects();
    let updatedCount = 0;

    for (const project of projects) {
      const users = await this.repos.entities.listMonitoredUsers(project.id);
      const halfLifeMinutes = project.settings.thresholds.risk_half_life_minutes;
      const maxAgeMinutes = project.settings.thresholds.signal_max_age_minutes;

      for (const user of users) {
        if (user.current_risk <= 0) continue;
        const activeSignals = await this.repos.detection.listActiveSignals(
          project.id,
          user.id,
          now,
          maxAgeMinutes,
        );
        const evaluated = computeUserRisk(activeSignals, now, {
          halfLifeMinutes,
          maxAgeMinutes,
        });

        if (evaluated.score !== user.current_risk || evaluated.status !== user.current_status) {
          await this.repos.detection.insertRiskSnapshot({
            project_id: project.id,
            user_id: user.id,
            ts: now,
            score: evaluated.score,
            status: evaluated.status,
            reasons: evaluated.reasons,
          });
          await this.repos.entities.updateMonitoredUserRisk(
            project.id,
            user.id,
            evaluated.score,
            evaluated.status,
          );
          updatedCount += 1;
        }
      }
    }

    return updatedCount;
  }
}
