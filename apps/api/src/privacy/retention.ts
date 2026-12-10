import type { RepositoryRegistry } from '../db/index.js';

export interface ProjectRetentionOutcome {
  project_id: string;
  ip_entities_raw_ips_cleared: number;
  events_raw_ips_cleared: number;
  events_deleted: number;
}

export interface PrivacyRetentionSummary {
  as_of: string;
  projects_processed: number;
  total_raw_ips_cleared: number;
  total_events_deleted: number;
  per_project: ProjectRetentionOutcome[];
}

/**
 * Enforces per-project raw IP retention (Section 3) and event retention (FR-STO-2).
 */
export async function runPrivacyRetentionJob(
  repos: RepositoryRegistry,
  now: Date = new Date(),
): Promise<PrivacyRetentionSummary> {
  const projects = await repos.projects.listProjects();
  const perProject: ProjectRetentionOutcome[] = [];
  let totalRawIpsCleared = 0;
  let totalEventsDeleted = 0;

  for (const project of projects) {
    const eventCutoff = new Date(
      now.getTime() - project.settings.privacy.event_retention_days * 86_400_000,
    );

    const [ipEntitiesCleared, eventsRawCleared, eventsDeleted] = await Promise.all([
      repos.entities.purgeExpiredRawIps(project.id, now),
      repos.events.purgeExpiredRawIps(project.id, now),
      repos.events.purgeExpiredEvents(project.id, eventCutoff),
    ]);

    totalRawIpsCleared += ipEntitiesCleared + eventsRawCleared;
    totalEventsDeleted += eventsDeleted;
    perProject.push({
      project_id: project.id,
      ip_entities_raw_ips_cleared: ipEntitiesCleared,
      events_raw_ips_cleared: eventsRawCleared,
      events_deleted: eventsDeleted,
    });
  }

  return {
    as_of: now.toISOString(),
    projects_processed: projects.length,
    total_raw_ips_cleared: totalRawIpsCleared,
    total_events_deleted: totalEventsDeleted,
    per_project: perProject,
  };
}
