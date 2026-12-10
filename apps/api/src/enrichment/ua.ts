import { UAParser } from 'ua-parser-js';

export interface UserAgentInfo {
  browser: string | null;
  os: string | null;
  deviceClass: string | null;
}

const CLI_PATTERNS: ReadonlyArray<{ needle: string; label: string }> = [
  { needle: 'yt-dlp', label: 'yt-dlp' },
  { needle: 'ffmpeg', label: 'ffmpeg' },
  { needle: 'python-requests', label: 'python-requests' },
  { needle: 'curl', label: 'curl' },
  { needle: 'wget', label: 'wget' },
  { needle: 'headless', label: 'Headless' },
];

export function parseUserAgent(uaHeader: string | undefined): UserAgentInfo {
  if (!uaHeader || uaHeader.trim().length === 0) {
    return { browser: null, os: null, deviceClass: null };
  }

  const lower = uaHeader.toLowerCase();
  for (const cli of CLI_PATTERNS) {
    if (lower.includes(cli.needle)) {
      return {
        browser: cli.label,
        os: null,
        deviceClass: 'bot',
      };
    }
  }

  const parsed = new UAParser(uaHeader).getResult();
  const browser = parsed.browser.name ?? null;
  const os = parsed.os.name ?? null;
  const deviceType = parsed.device.type;
  const deviceClass =
    deviceType === 'mobile' || deviceType === 'tablet' || deviceType === 'smarttv'
      ? deviceType
      : browser || os
        ? 'desktop'
        : null;

  return { browser, os, deviceClass };
}
