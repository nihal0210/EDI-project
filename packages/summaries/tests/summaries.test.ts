import { describe, expect, it } from 'vitest';
import {
  buildSafeReportPrompt,
  getSummariesPackageName,
  ResilientSummaryProvider,
  TemplateSummaryProvider,
  validatePromptHasNoPii,
  validateReportSummaryOutput,
  type WeeklyReportFacts,
} from '../src/index.js';

const SAMPLE_FACTS: WeeklyReportFacts = {
  project_name: 'Course Platform',
  period_start: '2026-12-03T00:00:00.000Z',
  period_end: '2026-12-10T00:00:00.000Z',
  active_users: 25,
  new_users: 4,
  login_success_count: 90,
  login_failed_count: 10,
  login_failure_rate: 10,
  peak_hour_utc: 15,
  top_countries: [{ country: 'IN', count: 80 }],
  device_mix: [{ device_class: 'desktop', count: 20 }],
  alerts_by_type: { rule_r1: 2 },
  top_risky_users: [{ external_uid: 'user-alice', current_risk: 60, current_status: 'SUSPICIOUS' }],
  content_most_accessed: [{ resource: 'course42/video1', count: 40 }],
};

describe('@watchtower/summaries (Section 14.10)', () => {
  it('returns package name and always generates non-empty text via TemplateSummaryProvider', async () => {
    expect(getSummariesPackageName()).toBe('@watchtower/summaries@0.1.0');

    const template = new TemplateSummaryProvider();
    const res = await template.summarizeReport(SAMPLE_FACTS);
    expect(res.providerUsed).toBe('template');
    expect(res.text.length).toBeGreaterThan(20);
    expect(res.text).toContain('25 active users');
    expect(res.text).toContain('user-alice');
  });

  it('builds PII-free prompts with zero raw IPs, emails, or event logs', () => {
    const prompt = buildSafeReportPrompt(SAMPLE_FACTS);
    const check = validatePromptHasNoPii(prompt);
    expect(check.valid).toBe(true);
    expect(validatePromptHasNoPii('User alice@demo.test logged in from 203.0.113.10').valid).toBe(
      false,
    );
  });

  it('discards AI outputs containing invented numbers or user IDs and falls back to template', async () => {
    // Reject hallucinated number ("999")
    const inventedNum = validateReportSummaryOutput(
      'Course Platform had 999 active users this week.',
      SAMPLE_FACTS,
    );
    expect(inventedNum.valid).toBe(false);

    // Reject hallucinated user id ("user-mallory")
    const inventedUser = validateReportSummaryOutput(
      'Highest risk came from user-mallory with 2 alerts.',
      SAMPLE_FACTS,
    );
    expect(inventedUser.valid).toBe(false);

    // Valid response mentioning only numbers & uids from SAMPLE_FACTS passes
    const valid = validateReportSummaryOutput(
      'Course Platform saw 25 active users and 2 alerts; user user-alice reached score 60.',
      SAMPLE_FACTS,
    );
    expect(valid.valid).toBe(true);

    // Provider with mocked hallucinating LLM automatically falls back to template
    const hallucinatingProvider = new ResilientSummaryProvider('groq', {
      apiKey: 'gsk_fake_test_key',
      fetchFn: () =>
        Promise.resolve(
          new Response(
            JSON.stringify({
              choices: [
                { message: { content: 'Detected 777 compromised accounts including user-ghost.' } },
              ],
            }),
            { status: 200 },
          ),
        ),
    });

    const fallbackRes = await hallucinatingProvider.summarizeReport(SAMPLE_FACTS);
    expect(fallbackRes.providerRequested).toBe('groq');
    expect(fallbackRes.providerUsed).toBe('template');
    expect(fallbackRes.text).toContain('25 active users');
  });

  it('falls back cleanly to template on missing key, HTTP 429 rate limit, and timeout', async () => {
    const missingKey = new ResilientSummaryProvider('claude', { apiKey: '' });
    const missingRes = await missingKey.summarizeReport(SAMPLE_FACTS);
    expect(missingRes.providerUsed).toBe('template');
    expect(missingRes.fallbackReason).toContain('Missing');

    const rateLimited = new ResilientSummaryProvider('gemini', {
      apiKey: 'fake-key',
      fetchFn: () => Promise.resolve(new Response('Too Many Requests', { status: 429 })),
    });
    const rlRes = await rateLimited.summarizeReport(SAMPLE_FACTS);
    expect(rlRes.providerUsed).toBe('template');
    expect(rlRes.fallbackReason).toContain('429');

    const timedOut = new ResilientSummaryProvider('groq', {
      apiKey: 'fake-key',
      timeoutMs: 25,
      fetchFn: (_url, init) =>
        new Promise<Response>((_resolve, reject) => {
          init?.signal?.addEventListener('abort', () => {
            reject(new Error('Aborted'));
          });
        }),
    });
    const timeoutRes = await timedOut.summarizeReport(SAMPLE_FACTS);
    expect(timeoutRes.providerUsed).toBe('template');
    expect(timeoutRes.fallbackReason).toBeTruthy();
  });

  const liveKeyAvailable =
    process.env['RUN_LIVE_LLM_TESTS'] === '1' &&
    Boolean(
      process.env['GROQ_API_KEY'] ||
      process.env['ANTHROPIC_API_KEY'] ||
      process.env['GEMINI_API_KEY'],
    );

  if (!liveKeyAvailable) {
    console.info(
      '[summaries.test] Skipping live LLM provider call (set RUN_LIVE_LLM_TESTS=1 and a provider API key to run online)',
    );
  }

  it.skipIf(!liveKeyAvailable)(
    'calls real LLM provider within timeout when key is set',
    async () => {
      const providerName = process.env['GROQ_API_KEY']
        ? 'groq'
        : process.env['ANTHROPIC_API_KEY']
          ? 'claude'
          : 'gemini';
      const apiKey =
        providerName === 'groq'
          ? process.env['GROQ_API_KEY']
          : providerName === 'claude'
            ? process.env['ANTHROPIC_API_KEY']
            : process.env['GEMINI_API_KEY'];
      const provider = new ResilientSummaryProvider(providerName, {
        apiKey,
        model: process.env['ACTIVE_MODEL'],
        timeoutMs: 10_000,
      });
      const res = await provider.summarizeReport(SAMPLE_FACTS);
      expect(res.text.length).toBeGreaterThan(20);
    },
  );
});
