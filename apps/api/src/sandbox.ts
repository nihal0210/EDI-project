import crypto from 'node:crypto';
import Fastify from 'fastify';
import { DEFAULT_PROJECT_SETTINGS } from '@watchtower/shared';
import {
  createInMemoryRepositories,
  encryptSecret,
  generateProjectHmacSecret,
  parseEncryptionKey,
  verifyWebhookSignature,
  WebhookDispatcher,
} from './index.js';

async function main(): Promise<void> {
  const encKey = parseEncryptionKey(
    '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef',
  );
  const webhookSecret = 'whsec_sandbox_demo_secret';
  const receivedPayloads: Array<{ verified: boolean; payload: unknown }> = [];

  const receiver = Fastify({ logger: false });
  receiver.addContentTypeParser('application/json', { parseAs: 'string' }, (_req, body, done) => {
    done(null, body);
  });
  receiver.post('/hook', (request, reply) => {
    const rawBody = typeof request.body === 'string' ? request.body : JSON.stringify(request.body);
    const verified = verifyWebhookSignature({
      rawBody,
      timestampHeader: request.headers['x-watchtower-timestamp'] as string | undefined,
      signatureHeader: request.headers['x-watchtower-signature'] as string | undefined,
      secret: webhookSecret,
    });
    receivedPayloads.push({ verified, payload: JSON.parse(rawBody) });
    return reply.code(verified ? 200 : 401).send({ ok: verified });
  });

  const receiverAddr = await receiver.listen({ port: 0, host: '127.0.0.1' });

  try {
    const repos = createInMemoryRepositories();
    const project = await repos.projects.createProject({
      name: 'Webhook Sandbox',
      settings: { ...DEFAULT_PROJECT_SETTINGS, webhooks_enabled: true },
      hmac_secret_encrypted: encryptSecret(generateProjectHmacSecret(), encKey),
    });

    await repos.responseAndReports.createWebhookEndpoint({
      project_id: project.id,
      url: `${receiverAddr}/hook`,
      secret_encrypted: encryptSecret(webhookSecret, encKey),
      event_types: ['high_risk_login'],
      active: true,
    });

    const alert = await repos.detection.createAlert({
      project_id: project.id,
      rule_or_detector: 'rule_r4',
      severity: 'critical',
      title: 'Compromise chain detected',
      reasons: [
        {
          signal: 'compromise_chain',
          detector: 'rule_r4',
          probability: 0.85,
          decayed_probability: 0.85,
          summary: 'login_failed -> login_success -> config/settings',
        },
      ],
    });

    const dispatcher = new WebhookDispatcher({ repos, encryptionKey: encKey });
    await dispatcher.dispatchAlert({
      projectId: project.id,
      eventType: 'high_risk_login',
      externalUid: 'alice',
      alert,
      risk: { score: 85, status: 'CRITICAL', reasons: alert.reasons },
      suggestedAction: 'limit',
    });

    console.log(
      JSON.stringify(
        {
          receiverUrl: `${receiverAddr}/hook`,
          deliveryCount: (await repos.responseAndReports.listWebhookDeliveries(project.id)).length,
          received: receivedPayloads,
          randomCheckId: crypto.randomUUID(),
        },
        null,
        2,
      ),
    );
  } finally {
    await receiver.close();
  }
}

main().catch((err: unknown) => {
  console.error(err);
  process.exitCode = 1;
});
