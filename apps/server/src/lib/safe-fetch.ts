// SPDX-License-Identifier: AGPL-3.0-only
// Server-side fetch for untrusted URLs (link previews). Blocks private/loopback/link-local
// addresses at connect time (defeating DNS rebinding), limits size, time and redirects.
import { lookup as dnsLookup } from 'node:dns';
import http from 'node:http';
import https from 'node:https';
import net from 'node:net';

function isPrivateV4(ip: string): boolean {
  const [a, b] = ip.split('.').map(Number) as [number, number];
  return (
    a === 0 ||
    a === 10 ||
    a === 127 ||
    (a === 169 && b === 254) ||
    (a === 172 && b >= 16 && b <= 31) ||
    (a === 192 && b === 168) ||
    (a === 100 && b >= 64 && b <= 127) ||
    a >= 224 ||
    (a === 192 && b === 0) ||
    (a === 198 && (b === 18 || b === 19))
  );
}

/** Expand an IPv6 address to its eight 16-bit groups, or null if it is not one. */
function ipv6Groups(ip: string): number[] | null {
  let v = ip.toLowerCase();
  const zone = v.indexOf('%');
  if (zone >= 0) v = v.slice(0, zone);
  if (!net.isIPv6(v)) return null;
  // A trailing dotted IPv4 part stands for the last two groups.
  const dotted = /(\d+\.\d+\.\d+\.\d+)$/.exec(v);
  if (dotted) {
    const [a, b, c, d] = dotted[1]!.split('.').map(Number) as [number, number, number, number];
    v =
      v.slice(0, dotted.index) +
      (((a << 8) | b) >>> 0).toString(16) +
      ':' +
      ((c << 8) | d).toString(16);
  }
  const [head, tail] = v.includes('::') ? v.split('::') : [v, undefined];
  const h = head ? head.split(':') : [];
  const t = tail ? tail.split(':') : [];
  const fill = tail === undefined ? [] : Array(8 - h.length - t.length).fill('0');
  const groups = [...h, ...fill, ...t].map((g) => parseInt(g, 16));
  return groups.length === 8 ? groups : null;
}

/**
 * True for addresses a server-side fetch must never reach: loopback, private, link-local,
 * shared, multicast and reserved ranges, in IPv4 or IPv6 form, including IPv6 forms that
 * embed an IPv4 address (mapped, compatible, NAT64 and 6to4). Anything that is not a valid
 * IP address is treated as private.
 */
export function isPrivateAddress(ip: string): boolean {
  if (net.isIPv4(ip)) return isPrivateV4(ip);
  const g = ipv6Groups(ip);
  if (!g) return true;
  const v4 = (hi: number, lo: number) => `${hi >> 8}.${hi & 255}.${lo >> 8}.${lo & 255}`;
  const zeros = (n: number) => g.slice(0, n).every((x) => x === 0);
  if (zeros(8)) return true; // ::
  if (zeros(7) && g[7] === 1) return true; // ::1
  // ::ffff:a.b.c.d (mapped), ::a.b.c.d (compatible), 64:ff9b::a.b.c.d (NAT64)
  if (zeros(5) && (g[5] === 0xffff || g[5] === 0)) return isPrivateV4(v4(g[6]!, g[7]!));
  if (g[0] === 0x64 && g[1] === 0xff9b && g.slice(2, 6).every((x) => x === 0))
    return isPrivateV4(v4(g[6]!, g[7]!));
  if (g[0] === 0x2002) return isPrivateV4(v4(g[1]!, g[2]!)); // 6to4
  const first = g[0]!;
  return (
    (first & 0xfe00) === 0xfc00 || // fc00::/7 unique local
    (first & 0xffc0) === 0xfe80 || // fe80::/10 link-local
    (first & 0xffc0) === 0xfec0 || // fec0::/10 site-local (deprecated)
    (first & 0xff00) === 0xff00 || // ff00::/8 multicast
    zeros(5) // other ::/80 reserved forms
  );
}

const safeLookup: typeof dnsLookup = ((hostname: string, options: unknown, cb: unknown) => {
  const callback = (typeof options === 'function' ? options : cb) as (
    err: Error | null,
    address?: unknown,
    family?: number,
  ) => void;
  const opts = typeof options === 'object' && options ? (options as object) : {};
  dnsLookup(hostname, { ...opts, all: true }, (err, addresses) => {
    if (err) return callback(err);
    const list = addresses as unknown as { address: string; family: number }[];
    const bad = list.find((a) => isPrivateAddress(a.address));
    if (bad || list.length === 0) return callback(new Error(`Blocked address for ${hostname}`));
    if ((opts as { all?: boolean }).all) return callback(null, list);
    callback(null, list[0]!.address, list[0]!.family);
  });
}) as typeof dnsLookup;

export interface SafeResponse {
  status: number;
  url: string;
  contentType: string;
  body: Buffer;
}

export async function safeFetch(
  url: string,
  opts: {
    maxBytes?: number;
    timeoutMs?: number;
    maxRedirects?: number;
    accept?: string;
    /** Reject bodies over maxBytes instead of returning them truncated. */
    rejectTooLarge?: boolean;
    userAgent?: string;
  } = {},
): Promise<SafeResponse> {
  const maxBytes = opts.maxBytes ?? 512 * 1024;
  const timeoutMs = opts.timeoutMs ?? 5000;
  let current = new URL(url);
  for (let hop = 0; hop <= (opts.maxRedirects ?? 3); hop++) {
    if (current.protocol !== 'http:' && current.protocol !== 'https:')
      throw new Error('Unsupported protocol');
    if (
      net.isIP(current.hostname.replace(/^\[|\]$/g, '')) &&
      isPrivateAddress(current.hostname.replace(/^\[|\]$/g, ''))
    ) {
      throw new Error('Blocked address');
    }
    const res = await new Promise<SafeResponse | { redirect: string }>((resolve, reject) => {
      const mod = current.protocol === 'https:' ? https : http;
      const req = mod.get(
        current,
        {
          lookup: safeLookup,
          timeout: timeoutMs,
          headers: {
            'user-agent': opts.userAgent ?? 'OpenChat-LinkPreview/1.0',
            accept: opts.accept ?? 'text/html,*/*;q=0.5',
          },
        },
        (r) => {
          const status = r.statusCode ?? 0;
          if (status >= 300 && status < 400 && r.headers.location) {
            r.resume();
            return resolve({ redirect: new URL(r.headers.location, current).toString() });
          }
          const chunks: Buffer[] = [];
          let size = 0;
          r.on('data', (c: Buffer) => {
            size += c.length;
            if (size > maxBytes) {
              r.destroy();
              if (opts.rejectTooLarge) return reject(new Error('Response too large'));
              resolve({
                status,
                url: current.toString(),
                contentType: String(r.headers['content-type'] ?? ''),
                body: Buffer.concat(chunks),
              });
              return;
            }
            chunks.push(c);
          });
          r.on('end', () =>
            resolve({
              status,
              url: current.toString(),
              contentType: String(r.headers['content-type'] ?? ''),
              body: Buffer.concat(chunks),
            }),
          );
          r.on('error', reject);
        },
      );
      req.on('timeout', () => req.destroy(new Error('Timed out')));
      req.on('error', reject);
    });
    if ('redirect' in res) {
      current = new URL(res.redirect);
      continue;
    }
    return res;
  }
  throw new Error('Too many redirects');
}

/** POST JSON to a trusted (admin-configured) integration URL. */
export async function postJson(
  url: string,
  body: unknown,
  headers: Record<string, string> = {},
  timeoutMs = 5000,
) {
  const res = await fetch(url, {
    method: 'POST',
    headers: { 'content-type': 'application/json', 'user-agent': 'OpenChat/1.0', ...headers },
    body: JSON.stringify(body),
    signal: AbortSignal.timeout(timeoutMs),
  });
  const text = await res.text();
  let data: unknown;
  try {
    data = text ? JSON.parse(text) : null;
  } catch {
    data = { text };
  }
  return { status: res.status, data };
}
