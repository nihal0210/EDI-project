import crypto from 'node:crypto';
import { describe, expect, it } from 'vitest';
import { DEFAULT_PROJECT_SETTINGS } from '@watchtower/shared';
import type { RepositoryRegistry } from '../src/db/index.js';

export function defineRepositoryContractTests(
  suiteName: string,
  createRepos: () => Promise<{ repos: RepositoryRegistry; cleanup: () => Promise<void> }>,
): void {
  describe(suiteName, () => {
    it('supports insert and read across all 18 tables', async () => {
      const { repos, cleanup } = await createRepos();
      try {
        const t0 = new Date('2026-12-10T10:00:00.000Z');
        const t1 = new Date('2026-12-10T10:05:00.000Z');

        const project = await repos.projects.createProject({
          name: 'Alpha Project',
          settings: DEFAULT_PROJECT_SETTINGS,
          hmac_secret_encrypted: 'enc:secret-a',
        });
        expect((await repos.projects.getProjectById(project.id))?.name).toBe('Alpha Project');

        const updatedSettings = structuredClone(DEFAULT_PROJECT_SETTINGS);
        updatedSettings.privacy.store_raw_ip = true;
        const updatedProject = await repos.projects.updateProjectSettings(
          project.id,
          updatedSettings,
        );
        expect(updatedProject?.settings.privacy.store_raw_ip).toBe(true);

        const withCreds = await repos.projects.updateProjectFirebaseCredentials(
          project.id,
          'enc:firebase-sa',
        );
        expect(withCreds?.firebase_credentials_encrypted).toBe('enc:firebase-sa');
        const clearedCreds = await repos.projects.updateProjectFirebaseCredentials(
          project.id,
          null,
        );
        expect(clearedCreds?.firebase_credentials_encrypted).toBeNull();

        const apiKey = await repos.projects.createApiKey({
          project_id: project.id,
          kind: 'pk',
          key_hash: `hash_${crypto.randomUUID()}`,
          prefix: 'pk_test_',
          allowed_origins: ['http://localhost:5173'],
        });
        expect(await repos.projects.listApiKeys(project.id)).toHaveLength(1);
        expect((await repos.projects.findApiKeyByHash(apiKey.key_hash))?.id).toBe(apiKey.id);
        const revoked = await repos.projects.revokeApiKey(project.id, apiKey.id, t1);
        expect(revoked?.revoked_at).not.toBeNull();

        const admin = await repos.projects.createAdminUser({
          project_id: project.id,
          email: `owner-${crypto.randomUUID()}@watchtower.test`,
          password_hash: 'argon2:hash',
          role: 'owner',
          project_ids: [project.id],
        });
        expect((await repos.projects.findAdminUserByEmail(admin.email))?.id).toBe(admin.id);
        expect(await repos.projects.listAdminUsersByProject(project.id)).toHaveLength(1);

        await repos.projects.appendAuditLog({
          project_id: project.id,
          admin_user_id: admin.id,
          action: 'project.created',
          detail: { name: project.name },
        });
        expect(await repos.projects.listAuditLogs(project.id)).toHaveLength(1);

        const user = await repos.entities.upsertMonitoredUser({
          project_id: project.id,
          external_uid: 'alice',
          seen_at: t0,
        });
        expect((await repos.entities.getMonitoredUserById(project.id, user.id))?.external_uid).toBe(
          'alice',
        );
        expect((await repos.entities.getMonitoredUserByExternalUid(project.id, 'alice'))?.id).toBe(
          user.id,
        );
        await repos.entities.updateMonitoredUserRisk(project.id, user.id, 75, 'CRITICAL');
        const riskyUsers = await repos.entities.listMonitoredUsers(project.id);
        expect(riskyUsers[0]?.current_risk).toBe(75);
        expect(riskyUsers[0]?.current_status).toBe('CRITICAL');

        const device = await repos.entities.upsertDevice({
          project_id: project.id,
          device_key: 'dev-1',
          user_id: user.id,
          seen_at: t0,
          ua_browser: 'Chrome',
          ua_os: 'Windows',
          ua_device_class: 'desktop',
        });
        expect((await repos.entities.getDeviceByKey(project.id, user.id, 'dev-1'))?.id).toBe(
          device.id,
        );
        expect(await repos.entities.listDevicesByUser(project.id, user.id)).toHaveLength(1);

        const session = await repos.entities.upsertSession({
          project_id: project.id,
          session_key: 'sess-1',
          user_id: user.id,
          device_id: device.id,
          started_at: t0,
          last_heartbeat_at: t1,
        });
        expect((await repos.entities.getSessionByKey(project.id, 'sess-1'))?.id).toBe(session.id);
        expect(await repos.entities.listSessionsByUser(project.id, user.id)).toHaveLength(1);

        const ip = await repos.entities.upsertIpEntity({
          project_id: project.id,
          ip_hash: 'hmac-ip-1',
          country: 'IN',
          city: 'Pune',
          lat: 18.52,
          lon: 73.86,
          asn: 9829,
          isp: 'BSNL',
          seen_at: t0,
        });
        expect((await repos.entities.getIpEntityByHash(project.id, 'hmac-ip-1'))?.city).toBe(
          'Pune',
        );
        expect(await repos.entities.listIpEntities(project.id)).toHaveLength(1);

        const resource = await repos.entities.upsertResource({
          project_id: project.id,
          name: 'config/settings',
          sensitivity: 'sensitive',
          seen_at: t0,
        });
        expect((await repos.entities.getResourceByName(project.id, 'config/settings'))?.id).toBe(
          resource.id,
        );
        expect(await repos.entities.listResources(project.id)).toHaveLength(1);

        const eventId = crypto.randomUUID();
        const evRes = await repos.events.insertEvent({
          project_id: project.id,
          event_id: eventId,
          type: 'resource_access',
          ts: t0,
          user_id: user.id,
          session_id: session.id,
          device_id: device.id,
          ip_id: ip.id,
          resource_id: resource.id,
          status: 'ok',
          source: 'sdk',
          meta: { bytes: 1024 },
        });
        expect(evRes.inserted).toBe(true);
        expect((await repos.events.getEventByEventId(project.id, eventId))?.type).toBe(
          'resource_access',
        );
        expect(await repos.events.listEvents(project.id, { user_id: user.id })).toHaveLength(1);
        expect(await repos.events.countEventsByType(project.id)).toEqual({
          resource_access: 1,
        });

        await repos.graph.upsertEdge({
          project_id: project.id,
          relation: 'ACCESSED',
          src_type: 'SESSION',
          src_id: session.id,
          dst_type: 'RESOURCE',
          dst_id: resource.id,
          seen_at: t0,
          event_id: evRes.event.id,
        });
        expect(await repos.graph.listEdges(project.id)).toHaveLength(1);

        await repos.detection.insertSignal({
          project_id: project.id,
          user_id: user.id,
          detector: 'rule_r4',
          signal_type: 'compromise_chain',
          probability: 0.85,
          created_at: t0,
          expires_at: new Date(t0.getTime() + 6 * 3600 * 1000),
          evidence: { resource: 'config/settings' },
        });
        expect(await repos.detection.listSignals(project.id, user.id)).toHaveLength(1);
        expect(await repos.detection.listActiveSignals(project.id, user.id, t1, 360)).toHaveLength(
          1,
        );

        await repos.detection.insertRiskSnapshot({
          project_id: project.id,
          user_id: user.id,
          ts: t0,
          score: 85,
          status: 'CRITICAL',
          reasons: [
            {
              signal: 'compromise_chain',
              detector: 'rule_r4',
              probability: 0.85,
              decayed_probability: 0.85,
              summary: 'Login failed then succeeded then accessed sensitive resource',
            },
          ],
        });
        expect(await repos.detection.listRiskSnapshots(project.id, user.id)).toHaveLength(1);

        const alert = await repos.detection.createAlert({
          project_id: project.id,
          user_id: user.id,
          rule_or_detector: 'rule_r4',
          severity: 'critical',
          title: 'Compromise chain detected',
          reasons: [],
          created_at: t0,
        });
        expect((await repos.detection.getAlertById(project.id, alert.id))?.state).toBe('open');
        await repos.detection.updateAlertState(project.id, alert.id, 'investigating', t1);
        expect(
          (await repos.detection.listAlerts(project.id, { state: 'investigating' })).length,
        ).toBe(1);

        await repos.detection.upsertBaseline({
          project_id: project.id,
          user_id: user.id,
          feature_name: 'hourly_hist',
          stats: { bins: [1, 2, 3] },
        });
        expect(
          (await repos.detection.getBaseline(project.id, user.id, 'hourly_hist'))?.stats,
        ).toEqual({ bins: [1, 2, 3] });

        const endpoint = await repos.responseAndReports.createWebhookEndpoint({
          project_id: project.id,
          url: 'https://host.example/hook',
          secret_encrypted: 'enc:whsec',
          event_types: ['high_risk_login'],
        });
        expect(await repos.responseAndReports.listWebhookEndpoints(project.id)).toHaveLength(1);

        await repos.responseAndReports.recordWebhookDelivery({
          project_id: project.id,
          endpoint_id: endpoint.id,
          alert_id: alert.id,
          attempt: 1,
          status_code: 200,
          delivered_at: t1,
        });
        expect(
          await repos.responseAndReports.listWebhookDeliveries(project.id, alert.id),
        ).toHaveLength(1);

        await repos.responseAndReports.createReport({
          project_id: project.id,
          period_start: t0,
          period_end: t1,
          metrics: { active_users: 1 },
          summary_text: 'One active user observed.',
        });
        expect(await repos.responseAndReports.listReports(project.id)).toHaveLength(1);
      } finally {
        await cleanup();
      }
    });

    it('enforces strict tenant isolation across every repository method', async () => {
      const { repos, cleanup } = await createRepos();
      try {
        const t0 = new Date('2026-12-10T10:00:00.000Z');
        const projectA = await repos.projects.createProject({
          name: 'Tenant A',
          settings: DEFAULT_PROJECT_SETTINGS,
          hmac_secret_encrypted: 'enc:a',
        });
        const projectB = await repos.projects.createProject({
          name: 'Tenant B',
          settings: DEFAULT_PROJECT_SETTINGS,
          hmac_secret_encrypted: 'enc:b',
        });

        const keyA = await repos.projects.createApiKey({
          project_id: projectA.id,
          kind: 'sk',
          key_hash: `hash_${crypto.randomUUID()}`,
          prefix: 'sk_a_',
        });
        const adminA = await repos.projects.createAdminUser({
          project_id: projectA.id,
          email: `admin-a-${crypto.randomUUID()}@watchtower.test`,
          password_hash: 'argon2:a',
          role: 'owner',
          project_ids: [projectA.id],
        });
        await repos.projects.appendAuditLog({
          project_id: projectA.id,
          admin_user_id: adminA.id,
          action: 'key.created',
        });

        const userA = await repos.entities.upsertMonitoredUser({
          project_id: projectA.id,
          external_uid: 'shared-uid',
          seen_at: t0,
        });
        const devA = await repos.entities.upsertDevice({
          project_id: projectA.id,
          device_key: 'dev-shared',
          user_id: userA.id,
          seen_at: t0,
        });
        const sessA = await repos.entities.upsertSession({
          project_id: projectA.id,
          session_key: 'sess-shared',
          user_id: userA.id,
          device_id: devA.id,
          started_at: t0,
        });
        const ipA = await repos.entities.upsertIpEntity({
          project_id: projectA.id,
          ip_hash: 'ip-hash-shared',
          seen_at: t0,
        });
        const resA = await repos.entities.upsertResource({
          project_id: projectA.id,
          name: 'finance/report',
          sensitivity: 'sensitive',
          seen_at: t0,
        });
        const eventIdA = crypto.randomUUID();
        const evA = await repos.events.insertEvent({
          project_id: projectA.id,
          event_id: eventIdA,
          type: 'resource_access',
          ts: t0,
          user_id: userA.id,
          session_id: sessA.id,
          device_id: devA.id,
          ip_id: ipA.id,
          resource_id: resA.id,
          source: 'sdk',
        });
        await repos.graph.upsertEdge({
          project_id: projectA.id,
          relation: 'ACCESSED',
          src_type: 'SESSION',
          src_id: sessA.id,
          dst_type: 'RESOURCE',
          dst_id: resA.id,
          seen_at: t0,
          event_id: evA.event.id,
        });
        await repos.detection.insertSignal({
          project_id: projectA.id,
          user_id: userA.id,
          detector: 'rule_r1',
          signal_type: 'repeated_failed_logins',
          probability: 0.6,
          created_at: t0,
          expires_at: new Date(t0.getTime() + 3600_000),
        });
        await repos.detection.insertRiskSnapshot({
          project_id: projectA.id,
          user_id: userA.id,
          ts: t0,
          score: 60,
          status: 'SUSPICIOUS',
          reasons: [],
        });
        const alertA = await repos.detection.createAlert({
          project_id: projectA.id,
          user_id: userA.id,
          rule_or_detector: 'rule_r1',
          severity: 'high',
          title: 'Brute force',
          reasons: [],
          created_at: t0,
        });
        await repos.detection.upsertBaseline({
          project_id: projectA.id,
          user_id: userA.id,
          feature_name: 'countries',
          stats: { list: ['IN'] },
        });
        await repos.detection.upsertBaseline({
          project_id: projectA.id,
          user_id: null,
          feature_name: 'project_fallback',
          stats: { median: 2 },
        });
        const epA = await repos.responseAndReports.createWebhookEndpoint({
          project_id: projectA.id,
          url: 'https://a.example/hook',
          secret_encrypted: 'enc:a',
          event_types: ['high_risk_login'],
        });
        await repos.responseAndReports.recordWebhookDelivery({
          project_id: projectA.id,
          endpoint_id: epA.id,
          alert_id: alertA.id,
          attempt: 1,
          status_code: 200,
        });
        await repos.responseAndReports.createReport({
          project_id: projectA.id,
          period_start: t0,
          period_end: t0,
          metrics: { events: 1 },
          summary_text: 'Tenant A report',
        });

        // Query every project-scoped method with projectB and assert zero cross-tenant leaks
        expect(await repos.projects.listApiKeys(projectB.id)).toEqual([]);
        expect(await repos.projects.revokeApiKey(projectB.id, keyA.id)).toBeNull();
        expect(await repos.projects.listAdminUsersByProject(projectB.id)).toEqual([]);
        const updatedAdminA = await repos.projects.updateAdminUserProjects(adminA.id, [
          projectA.id,
          projectB.id,
        ]);
        expect(updatedAdminA?.project_ids).toEqual([projectA.id, projectB.id]);
        expect(await repos.projects.listAuditLogs(projectB.id)).toEqual([]);

        expect(await repos.entities.getMonitoredUserById(projectB.id, userA.id)).toBeNull();
        expect(
          await repos.entities.getMonitoredUserByExternalUid(projectB.id, 'shared-uid'),
        ).toBeNull();
        expect(await repos.entities.listMonitoredUsers(projectB.id)).toEqual([]);
        expect(
          await repos.entities.updateMonitoredUserRisk(projectB.id, userA.id, 90, 'CRITICAL'),
        ).toBeNull();
        expect(await repos.entities.getDeviceByKey(projectB.id, userA.id, 'dev-shared')).toBeNull();
        expect(await repos.entities.listDevices(projectB.id)).toEqual([]);
        expect(await repos.entities.listDevicesByUser(projectB.id, userA.id)).toEqual([]);
        expect(await repos.entities.getSessionByKey(projectB.id, 'sess-shared')).toBeNull();
        expect(await repos.entities.listSessions(projectB.id)).toEqual([]);
        expect(await repos.entities.listSessionsByUser(projectB.id, userA.id)).toEqual([]);
        expect(await repos.entities.getIpEntityByHash(projectB.id, 'ip-hash-shared')).toBeNull();
        expect(await repos.entities.listIpEntities(projectB.id)).toEqual([]);
        expect(await repos.entities.getResourceByName(projectB.id, 'finance/report')).toBeNull();
        expect(await repos.entities.listResources(projectB.id)).toEqual([]);

        expect(await repos.events.getEventById(projectB.id, evA.event.id)).toBeNull();
        expect(await repos.events.getEventByEventId(projectB.id, eventIdA)).toBeNull();
        expect(await repos.events.listEvents(projectB.id)).toEqual([]);
        expect(await repos.events.countEventsByType(projectB.id)).toEqual({});
        expect(
          await repos.entities.purgeExpiredRawIps(projectB.id, new Date(t0.getTime() + 86_400_000)),
        ).toBe(0);
        expect(
          await repos.events.purgeExpiredRawIps(projectB.id, new Date(t0.getTime() + 86_400_000)),
        ).toBe(0);
        expect(
          await repos.events.purgeExpiredEvents(projectB.id, new Date(t0.getTime() + 86_400_000)),
        ).toBe(0);
        expect(
          await repos.entities.purgeExpiredRawIps(projectB.id, new Date(t0.getTime() + 86_400_000)),
        ).toBe(0);
        expect(
          await repos.events.purgeExpiredRawIps(projectB.id, new Date(t0.getTime() + 86_400_000)),
        ).toBe(0);
        expect(
          await repos.events.purgeExpiredEvents(projectB.id, new Date(t0.getTime() + 86_400_000)),
        ).toBe(0);

        expect(await repos.graph.listEdges(projectB.id)).toEqual([]);

        expect(await repos.detection.listActiveSignals(projectB.id, userA.id, t0, 360)).toEqual([]);
        expect(await repos.detection.listSignals(projectB.id)).toEqual([]);
        expect(await repos.detection.listRiskSnapshots(projectB.id, userA.id)).toEqual([]);
        expect(await repos.detection.listLatestRiskSnapshotsAt(projectB.id, t0)).toEqual([]);
        expect(await repos.detection.getAlertById(projectB.id, alertA.id)).toBeNull();
        expect(await repos.detection.listAlerts(projectB.id)).toEqual([]);
        expect(
          await repos.detection.updateAlertState(projectB.id, alertA.id, 'resolved'),
        ).toBeNull();
        expect(await repos.detection.getBaseline(projectB.id, userA.id, 'countries')).toBeNull();
        expect(await repos.detection.getBaseline(projectB.id, null, 'project_fallback')).toBeNull();

        expect(await repos.responseAndReports.listWebhookEndpoints(projectB.id)).toEqual([]);
        expect(await repos.responseAndReports.listWebhookDeliveries(projectB.id)).toEqual([]);
        expect(await repos.responseAndReports.listReports(projectB.id)).toEqual([]);

        // Also ensure Tenant A data remained completely untouched by Tenant B mutations
        expect((await repos.projects.listApiKeys(projectA.id))[0]?.revoked_at).toBeNull();
        expect((await repos.detection.getAlertById(projectA.id, alertA.id))?.state).toBe('open');
      } finally {
        await cleanup();
      }
    });

    it('creates monthly partitions on demand and enforces unique event_id per project', async () => {
      const { repos, cleanup } = await createRepos();
      try {
        const projectA = await repos.projects.createProject({
          name: 'Partition A',
          settings: DEFAULT_PROJECT_SETTINGS,
          hmac_secret_encrypted: 'enc:pa',
        });
        const projectB = await repos.projects.createProject({
          name: 'Partition B',
          settings: DEFAULT_PROJECT_SETTINGS,
          hmac_secret_encrypted: 'enc:pb',
        });

        const futureMonth = new Date('2027-06-15T12:00:00.000Z');
        const partName = await repos.events.ensurePartition(futureMonth);
        expect(partName).toBe('events_2027_06');

        const sharedEventId = crypto.randomUUID();
        const first = await repos.events.insertEvent({
          project_id: projectA.id,
          event_id: sharedEventId,
          type: 'login_success',
          ts: futureMonth,
          source: 'sdk',
        });
        expect(first.inserted).toBe(true);
        expect(first.duplicate).toBe(false);

        // Same event_id in the same project (even in a different month) must be treated as duplicate
        const duplicateSameMonth = await repos.events.insertEvent({
          project_id: projectA.id,
          event_id: sharedEventId,
          type: 'login_success',
          ts: futureMonth,
          source: 'sdk',
        });
        expect(duplicateSameMonth.inserted).toBe(false);
        expect(duplicateSameMonth.duplicate).toBe(true);

        const duplicateOtherMonth = await repos.events.insertEvent({
          project_id: projectA.id,
          event_id: sharedEventId,
          type: 'login_success',
          ts: new Date('2027-07-01T00:00:00.000Z'),
          source: 'sdk',
        });
        expect(duplicateOtherMonth.inserted).toBe(false);
        expect(duplicateOtherMonth.duplicate).toBe(true);

        // Same event_id in a DIFFERENT project must succeed
        const otherProject = await repos.events.insertEvent({
          project_id: projectB.id,
          event_id: sharedEventId,
          type: 'login_success',
          ts: futureMonth,
          source: 'sdk',
        });
        expect(otherProject.inserted).toBe(true);
        expect(otherProject.duplicate).toBe(false);
      } finally {
        await cleanup();
      }
    });
  });
}
