import type { ReportRow } from '../db/index.js';

function escapePdfText(text: string): string {
  return text
    .replace(/[^\x20-\x7e]/g, ' ')
    .replace(/\\/g, '\\\\')
    .replace(/\(/g, '\\(')
    .replace(/\)/g, '\\)');
}

function wrapLine(line: string, maxChars = 84): string[] {
  if (line.length <= maxChars) return [line];
  const words = line.split(/\s+/);
  const wrapped: string[] = [];
  let current = '';
  for (const word of words) {
    if (current.length === 0) {
      current = word;
    } else if (current.length + 1 + word.length <= maxChars) {
      current = `${current} ${word}`;
    } else {
      wrapped.push(current);
      current = word;
    }
  }
  if (current.length > 0) wrapped.push(current);
  return wrapped;
}

/**
 * Generates a compact, standards-compliant single-page PDF 1.4 buffer for a stored ReportRow.
 */
export function buildReportPdfBuffer(report: ReportRow, projectName: string): Buffer {
  const m = report.metrics;
  const activeUsers = typeof m['active_users'] === 'number' ? String(m['active_users']) : '0';
  const newUsers = typeof m['new_users'] === 'number' ? String(m['new_users']) : '0';
  const loginOk =
    typeof m['login_success_count'] === 'number' ? String(m['login_success_count']) : '0';
  const loginFail =
    typeof m['login_failed_count'] === 'number' ? String(m['login_failed_count']) : '0';
  const failRate =
    typeof m['login_failure_rate'] === 'number' ? String(m['login_failure_rate']) : '0';

  const alertsByType =
    typeof m['alerts_by_type'] === 'object' && m['alerts_by_type'] !== null
      ? (m['alerts_by_type'] as Record<string, unknown>)
      : {};
  const topCountries = Array.isArray(m['top_countries'])
    ? (m['top_countries'] as Array<{ country?: string; count?: number }>)
    : [];
  const topUsers = Array.isArray(m['top_risky_users'])
    ? (m['top_risky_users'] as Array<{
        external_uid?: string;
        current_risk?: number;
        current_status?: string;
      }>)
    : [];

  const rawLines: string[] = [
    `Watchtower Security Report - ${projectName}`,
    `Period: ${report.period_start.toISOString().slice(0, 10)} to ${report.period_end.toISOString().slice(0, 10)}`,
    `Report ID: ${report.id}`,
    '',
    'Executive Summary:',
    ...wrapLine(report.summary_text),
    '',
    'Key Metrics:',
    `Active Users: ${activeUsers} | New Users: ${newUsers}`,
    `Logins: ${loginOk} succeeded, ${loginFail} failed (${failRate}% failure rate)`,
    '',
    'Alerts by Detector:',
    ...(Object.keys(alertsByType).length > 0
      ? Object.entries(alertsByType).map(([k, v]) => `- ${k}: ${String(v)}`)
      : ['- None']),
    '',
    'Top Countries:',
    ...(topCountries.length > 0
      ? topCountries.slice(0, 5).map((c) => `- ${c.country ?? 'UNKNOWN'}: ${String(c.count ?? 0)}`)
      : ['- None']),
    '',
    'Top Risky Users:',
    ...(topUsers.length > 0
      ? topUsers
          .slice(0, 5)
          .map(
            (u) =>
              `- ${u.external_uid ?? 'unknown'}: score ${String(u.current_risk ?? 0)} (${u.current_status ?? 'ACTIVE'})`,
          )
      : ['- None']),
  ];

  const streamOps = ['BT', '/F1 10 Tf', '50 760 Td', '14 TL'];
  for (const line of rawLines.slice(0, 48)) {
    streamOps.push(`(${escapePdfText(line)}) Tj T*`);
  }
  streamOps.push('ET');
  const contentStream = streamOps.join('\n');

  const objects: string[] = [
    '1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n',
    '2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n',
    '3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >>\nendobj\n',
    `4 0 obj\n<< /Length ${String(Buffer.byteLength(contentStream, 'utf8'))} >>\nstream\n${contentStream}\nendstream\nendobj\n`,
    '5 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>\nendobj\n',
  ];

  const header = '%PDF-1.4\n';
  const offsets: number[] = [];
  let body = header;
  for (const obj of objects) {
    offsets.push(Buffer.byteLength(body, 'utf8'));
    body += obj;
  }

  const xrefOffset = Buffer.byteLength(body, 'utf8');
  let xref = `xref\n0 ${String(objects.length + 1)}\n0000000000 65535 f \n`;
  for (const off of offsets) {
    xref += `${String(off).padStart(10, '0')} 00000 n \n`;
  }
  const trailer = `trailer\n<< /Size ${String(objects.length + 1)} /Root 1 0 R >>\nstartxref\n${String(xrefOffset)}\n%%EOF\n`;

  return Buffer.from(body + xref + trailer, 'utf8');
}
