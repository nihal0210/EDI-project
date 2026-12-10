import fs from 'node:fs';
import path from 'node:path';
import maxmind, { type AsnResponse, type CityResponse, type Reader } from 'maxmind';

export interface GeoInfo {
  country: string | null;
  city: string | null;
  lat: number | null;
  lon: number | null;
  asn: number | null;
  isp: string | null;
}

export interface GeoResolver {
  resolve(ip: string): Promise<GeoInfo>;
}

export function roundCoordinate(value: number | null | undefined): number | null {
  if (value === null || value === undefined || !Number.isFinite(value)) {
    return null;
  }
  return Math.round(value * 100) / 100;
}

export const FIXTURE_CITY_GEO: Record<string, GeoInfo> = {
  // Pune (multiple fixture IPs on home broadband & mobile networks)
  '203.0.113.10': {
    country: 'IN',
    city: 'Pune',
    lat: 18.52,
    lon: 73.86,
    asn: 9829,
    isp: 'BSNL Broadband',
  },
  '203.0.113.11': {
    country: 'IN',
    city: 'Pune',
    lat: 18.52,
    lon: 73.86,
    asn: 9829,
    isp: 'BSNL Broadband',
  },
  '203.0.113.12': {
    country: 'IN',
    city: 'Pune',
    lat: 18.52,
    lon: 73.86,
    asn: 24560,
    isp: 'Airtel Mobile',
  },
  // Mumbai
  '203.0.113.20': {
    country: 'IN',
    city: 'Mumbai',
    lat: 19.08,
    lon: 72.88,
    asn: 55836,
    isp: 'Reliance Jio',
  },
  '203.0.113.21': {
    country: 'IN',
    city: 'Mumbai',
    lat: 19.08,
    lon: 72.88,
    asn: 9498,
    isp: 'Bharti Airtel',
  },
  // Delhi
  '203.0.113.30': {
    country: 'IN',
    city: 'Delhi',
    lat: 28.61,
    lon: 77.21,
    asn: 24560,
    isp: 'Airtel',
  },
  // Bengaluru
  '203.0.113.40': {
    country: 'IN',
    city: 'Bengaluru',
    lat: 12.97,
    lon: 77.59,
    asn: 17488,
    isp: 'ACT Fibernet',
  },
  // London
  '198.51.100.10': {
    country: 'GB',
    city: 'London',
    lat: 51.51,
    lon: -0.13,
    asn: 2856,
    isp: 'BT Group',
  },
  '198.51.100.11': {
    country: 'GB',
    city: 'London',
    lat: 51.51,
    lon: -0.13,
    asn: 5089,
    isp: 'Virgin Media',
  },
  // New York
  '192.0.2.10': {
    country: 'US',
    city: 'New York',
    lat: 40.71,
    lon: -74.01,
    asn: 701,
    isp: 'Verizon',
  },
  '192.0.2.11': {
    country: 'US',
    city: 'New York',
    lat: 40.71,
    lon: -74.01,
    asn: 7922,
    isp: 'Comcast',
  },
};

const EMPTY_GEO: GeoInfo = {
  country: null,
  city: null,
  lat: null,
  lon: null,
  asn: null,
  isp: null,
};

export function normalizeIp(rawIp: string): string {
  const trimmed = rawIp.trim();
  if (trimmed.startsWith('::ffff:')) {
    return trimmed.slice(7);
  }
  return trimmed;
}

export class FixtureResolver implements GeoResolver {
  private readonly table: Map<string, GeoInfo>;

  public constructor(extraFixtures: Record<string, GeoInfo> = {}) {
    this.table = new Map<string, GeoInfo>([
      ...Object.entries(FIXTURE_CITY_GEO),
      ...Object.entries(extraFixtures),
    ]);
  }

  public resolve(ip: string): Promise<GeoInfo> {
    const normalized = normalizeIp(ip);
    const match = this.table.get(normalized);
    if (!match) {
      if (normalized === '127.0.0.1' || normalized === '::1') {
        return Promise.resolve({
          country: 'LOCAL',
          city: 'Localhost',
          lat: 0,
          lon: 0,
          asn: 0,
          isp: 'Loopback',
        });
      }
      return Promise.resolve({ ...EMPTY_GEO });
    }
    return Promise.resolve({
      ...match,
      lat: roundCoordinate(match.lat),
      lon: roundCoordinate(match.lon),
    });
  }
}

export class MaxMindResolver implements GeoResolver {
  private constructor(
    private readonly cityReader: Reader<CityResponse> | null,
    private readonly asnReader: Reader<AsnResponse> | null,
  ) {}

  public static async open(dbDir: string): Promise<MaxMindResolver> {
    const cityPath = path.join(dbDir, 'GeoLite2-City.mmdb');
    const asnPath = path.join(dbDir, 'GeoLite2-ASN.mmdb');

    if (!fs.existsSync(cityPath)) {
      throw new Error(`GeoLite2-City.mmdb not found in ${dbDir}`);
    }

    const cityReader = await maxmind.open<CityResponse>(cityPath);
    const asnReader = fs.existsSync(asnPath) ? await maxmind.open<AsnResponse>(asnPath) : null;
    return new MaxMindResolver(cityReader, asnReader);
  }

  public resolve(ip: string): Promise<GeoInfo> {
    const normalized = normalizeIp(ip);
    const cityRes = this.cityReader?.get(normalized) ?? null;
    const asnRes = this.asnReader?.get(normalized) ?? null;

    return Promise.resolve({
      country: cityRes?.country?.iso_code ?? null,
      city: cityRes?.city?.names.en ?? null,
      lat: roundCoordinate(cityRes?.location?.latitude),
      lon: roundCoordinate(cityRes?.location?.longitude),
      asn: asnRes?.autonomous_system_number ?? null,
      isp: asnRes?.autonomous_system_organization ?? null,
    });
  }
}

export async function createGeoResolver(
  provider: string | undefined,
  maxMindDbPath: string | undefined,
): Promise<GeoResolver> {
  if (provider === 'maxmind') {
    if (!maxMindDbPath) {
      throw new Error('MAXMIND_DB_PATH is required when GEO_PROVIDER=maxmind');
    }
    return MaxMindResolver.open(maxMindDbPath);
  }
  return new FixtureResolver();
}
