import { describe, expect, it } from 'vitest';
import { createIngestEventSchema } from '@watchtower/shared';
import {
  convertCertLogonLines,
  convertLanlAuthLines,
  evaluateAlertsAgainstLabels,
  generateScenario,
} from '../src/index.js';

describe('@watchtower/simulator evaluation & dataset converter', () => {
  it('generates benign_forgotten_password as a deterministic hard negative', () => {
    const baseMs = Date.parse('2026-12-10T10:00:00.000Z');
    const res = generateScenario({
      scenario: 'benign_forgotten_password',
      seed: 123,
      baseTimeMs: baseMs,
    });
    expect(res.labels[0]?.expected_signal).toBeNull();
    const events = res.transmissions[0]?.events ?? [];
    expect(events.map((e) => e.type)).toEqual(['login_failed', 'login_failed', 'login_success']);
  });

  it('computes TP, FP, FN, precision, recall, F1, and detection delay from labels and alerts', () => {
    const summary = evaluateAlertsAgainstLabels({
      benignEventShare: 0.78,
      labels: [
        {
          scenario: 'brute_force',
          user: 'alice',
          start: '2026-12-10T10:00:00.000Z',
          end: '2026-12-10T10:00:50.000Z',
          expected_signal: 'repeated_failed_logins',
        },
        {
          scenario: 'impossible_travel',
          user: 'bob',
          start: '2026-12-10T10:00:00.000Z',
          end: '2026-12-10T10:30:00.000Z',
          expected_signal: 'impossible_travel',
        },
        {
          scenario: 'benign_travel',
          user: 'carol',
          start: '2026-12-10T07:00:00.000Z',
          end: '2026-12-10T10:00:00.000Z',
          expected_signal: null,
        },
      ],
      alerts: [
        {
          id: 'a1',
          external_uid: 'alice',
          rule_or_detector: 'rule_r1',
          severity: 'high',
          signals: ['repeated_failed_logins'],
          created_at: '2026-12-10T10:00:55.000Z',
        },
        {
          id: 'a2',
          external_uid: 'carol',
          rule_or_detector: 'baseline_b4',
          severity: 'low',
          signals: ['unusual_hour'],
          created_at: '2026-12-10T10:01:00.000Z',
        },
      ],
    });

    expect(summary.benign_event_share).toBe(0.78);
    expect(summary.hard_negative_critical_alerts).toBe(0);
    expect(summary.overall.tp).toBe(1);
    expect(summary.overall.fp).toBe(1);
    expect(summary.overall.fn).toBe(1);
    expect(summary.overall.precision).toBe(0.5);
    expect(summary.overall.recall).toBe(0.5);
    expect(summary.overall.f1).toBe(0.5);
    const r1 = summary.per_detector.find((d) => d.detector_or_signal === 'repeated_failed_logins');
    expect(r1?.mean_delay_ms).toBe(5000);
  });

  it('converts LANL auth.txt and CERT logon.csv slices into schema-valid Watchtower events', () => {
    const anchor = new Date('2026-12-01T00:00:00.000Z');
    const schema = createIngestEventSchema(() => new Date('2026-12-10T00:00:00.000Z'));

    const lanl = convertLanlAuthLines(
      [
        '1,U1@DOM1,U1@DOM1,C101,C102,Negotiate,Network,LogOn,Success',
        '15,U2@DOM1,U2@DOM1,C103,C104,Kerberos,Interactive,LogOn,Failure',
        'bad,line',
      ],
      anchor,
    );
    expect(lanl.linesParsed).toBe(2);
    expect(lanl.linesSkipped).toBe(1);
    expect(lanl.events[0]?.event.type).toBe('login_success');
    expect(lanl.events[1]?.event.type).toBe('login_failed');
    for (const item of lanl.events) {
      expect(() => schema.parse(item.event)).not.toThrow();
    }

    const cert = convertCertLogonLines([
      'id,date,user,pc,activity',
      '{X1},12/01/2026 08:30:00,ACM001,PC-1234,Logon',
      '{X2},12/01/2026 17:15:00,ACM001,PC-1234,Logoff',
    ]);
    expect(cert.linesParsed).toBe(2);
    expect(cert.events[0]?.event.type).toBe('login_success');
    expect(cert.events[1]?.event.type).toBe('logout');
    for (const item of cert.events) {
      expect(() => schema.parse(item.event)).not.toThrow();
    }
  });
});
