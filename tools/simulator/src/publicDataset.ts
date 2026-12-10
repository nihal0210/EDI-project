import crypto from 'node:crypto';
import type { IngestEvent } from '@watchtower/shared';

export interface ConvertedDatasetResult {
  format: 'lanl_auth' | 'cert_logon';
  linesParsed: number;
  linesSkipped: number;
  events: Array<{
    debugIp: string;
    event: IngestEvent;
  }>;
}

function deterministicUuid(seed: string): string {
  const hash = crypto.createHash('sha256').update(seed).digest();
  const bytes = Uint8Array.from(hash.subarray(0, 16));
  bytes[6] = ((bytes[6] ?? 0) & 0x0f) | 0x40;
  bytes[8] = ((bytes[8] ?? 0) & 0x3f) | 0x80;
  const hex = Buffer.from(bytes).toString('hex');
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20, 32)}`;
}

function syntheticIpFromHost(host: string): string {
  const hash = crypto.createHash('sha256').update(host).digest();
  const third = ((hash[0] ?? 1) % 250) + 1;
  const fourth = ((hash[1] ?? 1) % 250) + 1;
  return `198.51.${String(third)}.${String(fourth)}`;
}

/**
 * Converts a slice of LANL `auth.txt` lines:
 * `time,src_user@dom,dst_user@dom,src_comp,dst_comp,auth_type,logon_type,auth_orient,Success|Failure`
 * into Watchtower Common Event Schema events.
 */
export function convertLanlAuthLines(
  lines: readonly string[],
  anchorTime: Date = new Date('2026-12-01T00:00:00.000Z'),
): ConvertedDatasetResult {
  const events: Array<{ debugIp: string; event: IngestEvent }> = [];
  let linesSkipped = 0;

  for (let i = 0; i < lines.length; i += 1) {
    const raw = lines[i]?.trim();
    if (!raw || raw.startsWith('#')) continue;
    const cols = raw.split(',');
    if (cols.length < 9) {
      linesSkipped += 1;
      continue;
    }

    const offsetSec = Number.parseInt(cols[0] ?? '', 10);
    const srcUser = (cols[1] ?? '').trim();
    const srcComp = (cols[3] ?? '').trim();
    const dstComp = (cols[4] ?? '').trim();
    const authType = (cols[5] ?? '').trim();
    const logonType = (cols[6] ?? '').trim();
    const outcome = (cols[8] ?? '').trim().toLowerCase();

    if (
      !Number.isFinite(offsetSec) ||
      !srcUser ||
      srcUser === '?' ||
      (outcome !== 'success' && outcome !== 'failure')
    ) {
      linesSkipped += 1;
      continue;
    }

    const ts = new Date(anchorTime.getTime() + offsetSec * 1000).toISOString();
    const isSuccess = outcome === 'success';
    const uid = srcUser.replace(/[^a-zA-Z0-9_@.-]/g, '_');

    events.push({
      debugIp: syntheticIpFromHost(srcComp || dstComp || 'unknown'),
      event: {
        event_id: deterministicUuid(`lanl:${String(i)}:${raw}`),
        type: isSuccess ? 'login_success' : 'login_failed',
        timestamp: ts,
        external_uid: uid,
        session_id: `lanl-sess-${uid}-${srcComp || 'host'}`,
        device_id: `lanl-host-${srcComp || 'unknown'}`,
        ...(dstComp && dstComp !== '?' ? { resource: `host/${dstComp}` } : {}),
        status: isSuccess ? 'ok' : 'failed',
        ...(isSuccess ? {} : { error_code: `lanl/${authType || 'auth_failure'}` }),
        source: 'rest',
        meta: {
          dataset: 'lanl_auth',
          auth_type: authType,
          logon_type: logonType,
        },
      },
    });
  }

  return {
    format: 'lanl_auth',
    linesParsed: events.length,
    linesSkipped,
    events,
  };
}

/**
 * Converts a slice of CERT Insider Threat `logon.csv` lines:
 * `id,date,user,pc,activity` (where activity is `Logon` or `Logoff`).
 */
export function convertCertLogonLines(lines: readonly string[]): ConvertedDatasetResult {
  const events: Array<{ debugIp: string; event: IngestEvent }> = [];
  let linesSkipped = 0;

  for (let i = 0; i < lines.length; i += 1) {
    const raw = lines[i]?.trim();
    if (!raw || raw.toLowerCase().startsWith('id,date,')) continue;
    const cols = raw.split(',');
    if (cols.length < 5) {
      linesSkipped += 1;
      continue;
    }

    const recordId = (cols[0] ?? '').trim();
    const dateStr = (cols[1] ?? '').trim();
    const user = (cols[2] ?? '').trim();
    const pc = (cols[3] ?? '').trim();
    const activity = (cols[4] ?? '').trim().toLowerCase();

    const parsedDate = new Date(dateStr);
    if (!recordId || !user || Number.isNaN(parsedDate.getTime())) {
      linesSkipped += 1;
      continue;
    }

    const type = activity === 'logoff' ? 'logout' : 'login_success';
    events.push({
      debugIp: syntheticIpFromHost(pc || 'cert-pc'),
      event: {
        event_id: deterministicUuid(`cert:${recordId}:${user}`),
        type,
        timestamp: parsedDate.toISOString(),
        external_uid: user,
        session_id: `cert-sess-${user}-${pc}`,
        device_id: `cert-pc-${pc}`,
        status: 'ok',
        source: 'rest',
        meta: {
          dataset: 'cert_logon',
          activity,
        },
      },
    });
  }

  return {
    format: 'cert_logon',
    linesParsed: events.length,
    linesSkipped,
    events,
  };
}
