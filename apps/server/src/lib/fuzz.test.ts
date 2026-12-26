// SPDX-License-Identifier: AGPL-3.0-only
// Property-based fuzz tests for code that reads untrusted input: the SSRF address guard
// and the ZIP reader used for imports.
import * as fc from 'fast-check';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterAll, describe, expect, it } from 'vitest';
import { isPrivateAddress } from './safe-fetch.js';
import { openZip, ZipWriter } from './zip.js';

const RUNS = { numRuns: 2_000 };

const v4 = fc.tuple(fc.nat(255), fc.nat(255), fc.nat(255), fc.nat(255));
const dotted = ([a, b, c, d]: number[]) => `${a}.${b}.${c}.${d}`;
const hex = ([a, b, c, d]: number[]) =>
  `${((a! << 8) | b!).toString(16)}:${((c! << 8) | d!).toString(16)}`;

describe('fuzz: isPrivateAddress', () => {
  it('IPv6 forms that embed an IPv4 address classify like the IPv4 address', () => {
    fc.assert(
      fc.property(v4, (ip) => {
        const want = isPrivateAddress(dotted(ip));
        expect(isPrivateAddress(`::ffff:${dotted(ip)}`)).toBe(want);
        expect(isPrivateAddress(`::ffff:${hex(ip)}`)).toBe(want);
        expect(isPrivateAddress(`0:0:0:0:0:ffff:${hex(ip)}`)).toBe(want);
        expect(isPrivateAddress(`64:ff9b::${hex(ip)}`)).toBe(want);
        expect(isPrivateAddress(`2002:${hex(ip)}::1`)).toBe(want);
      }),
      RUNS,
    );
  });

  it('every loopback, private and link-local IPv4 address is blocked', () => {
    const priv = fc.oneof(
      v4.map(([, b, c, d]) => [127, b, c, d]),
      v4.map(([, b, c, d]) => [10, b, c, d]),
      v4.map(([, , c, d]) => [192, 168, c, d]),
      v4.map(([, b, c, d]) => [172, 16 + (b % 16), c, d]),
      v4.map(([, , c, d]) => [169, 254, c, d]),
    );
    fc.assert(
      fc.property(priv, (ip) => {
        expect(isPrivateAddress(dotted(ip))).toBe(true);
        expect(isPrivateAddress(`::ffff:${hex(ip)}`)).toBe(true);
      }),
      RUNS,
    );
  });

  it('anything that is not an IP address is blocked, and nothing throws', () => {
    fc.assert(
      fc.property(fc.string({ maxLength: 60 }), (s) => {
        const r = isPrivateAddress(s);
        expect(typeof r).toBe('boolean');
      }),
      RUNS,
    );
    for (const s of ['', 'localhost', '1.2.3', '::ffff:', '1::2::3', 'fe80::1%']) {
      expect(isPrivateAddress(s)).toBe(true);
    }
  });

  it('keeps public addresses reachable', () => {
    for (const s of ['8.8.8.8', '1.1.1.1', '2606:4700:4700::1111', '::ffff:8.8.8.8']) {
      expect(isPrivateAddress(s)).toBe(false);
    }
  });
});

describe('fuzz: ZIP reader', () => {
  const dir = mkdtempSync(join(tmpdir(), 'oc-zipfuzz-'));
  afterAll(() => rmSync(dir, { recursive: true, force: true }));
  let n = 0;

  async function makeZip(files: [string, Uint8Array][]) {
    const file = join(dir, `z${n++}.zip`);
    const w = new ZipWriter(file);
    for (const [name, data] of files) await w.add(name, Buffer.from(data));
    await w.close();
    return file;
  }

  const files = fc.uniqueArray(
    fc.tuple(
      fc.stringMatching(/^[a-z0-9_]{1,12}\.(json|txt)$/),
      fc.uint8Array({ maxLength: 2_000 }),
    ),
    { minLength: 1, maxLength: 5, selector: ([name]) => name },
  );

  it('round-trips what ZipWriter wrote', async () => {
    await fc.assert(
      fc.asyncProperty(files, async (fs) => {
        const z = openZip(await makeZip(fs));
        try {
          expect(z.entries.map((e) => e.name)).toEqual(fs.map(([name]) => name));
          z.entries.forEach((e, i) =>
            expect(Buffer.compare(e.read(), Buffer.from(fs[i]![1]))).toBe(0),
          );
        } finally {
          z.close();
        }
      }),
      { numRuns: 200 },
    );
  });

  it('corrupted archives fail with an Error, never a crash or a huge allocation', async () => {
    await fc.assert(
      fc.asyncProperty(
        files,
        fc.array(fc.tuple(fc.nat(), fc.nat(255)), { minLength: 1, maxLength: 12 }),
        fc.nat(),
        async (fs, flips, cut) => {
          const buf = Buffer.from((await import('node:fs')).readFileSync(await makeZip(fs)));
          for (const [pos, byte] of flips) buf[pos % buf.length] = byte;
          const bad = join(dir, `bad${n++}.zip`);
          writeFileSync(bad, cut % 4 === 0 ? buf.subarray(0, cut % buf.length) : buf);
          let z;
          try {
            z = openZip(bad);
          } catch (err) {
            expect(err).toBeInstanceOf(Error);
            return;
          }
          try {
            for (const e of z.entries) {
              try {
                const data = e.read();
                expect(data.length).toBeLessThanOrEqual(Math.max(e.size, 1));
              } catch (err) {
                expect(err).toBeInstanceOf(Error);
              }
            }
          } finally {
            z.close();
          }
        },
      ),
      { numRuns: 500 },
    );
  });

  it('rejects a central directory that claims to be larger than the file', () => {
    const eocd = Buffer.alloc(22);
    eocd.writeUInt32LE(0x06054b50, 0);
    eocd.writeUInt16LE(1, 10);
    eocd.writeUInt32LE(0xfffffff0, 12); // central directory size: ~4 GB
    eocd.writeUInt32LE(0, 16);
    const f = join(dir, 'huge-cd.zip');
    writeFileSync(f, eocd);
    expect(() => openZip(f)).toThrow(/Corrupt ZIP/);
  });
});
