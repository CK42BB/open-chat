// SPDX-License-Identifier: AGPL-3.0-only
// Property-based fuzz tests for the parsers that read untrusted message and search text.
import * as fc from 'fast-check';
import { describe, expect, it } from 'vitest';
import { extractUrls, matchesKeyword, parseMentions, stripCode } from './mentions.js';
import { parseSearchQuery } from './search.js';
import { replaceShortcodes } from './emoji.js';

const RUNS = { numRuns: 2_000 };

// Text biased towards the characters the parsers care about.
const chatText = fc.oneof(
  fc.string({ maxLength: 400 }),
  fc
    .array(
      fc.constantFrom(
        '@',
        '#',
        '`',
        '```',
        ':',
        '"',
        ' ',
        '\n',
        '.',
        '-',
        '_',
        '/',
        'a',
        'Z',
        '0',
        'é',
        '😀',
        'http://',
        'https://x.io/',
        'in:',
        'from:',
        'on:',
        'before:',
        'after:',
        'has:',
        'is:',
        '2026-02-30',
        '2026-99-99',
        '2026-12-01',
        'channel',
        'here',
        'everyone',
      ),
      { maxLength: 120 },
    )
    .map((a) => a.join('')),
);

describe('fuzz: mentions', () => {
  it('parseMentions never throws and returns normalized names', () => {
    fc.assert(
      fc.property(chatText, (text) => {
        const m = parseMentions(text);
        for (const u of m.usernames) {
          expect(u).toMatch(/^[a-z0-9][a-z0-9._-]{0,31}$/);
          expect(u).not.toMatch(/[._-]$/);
          expect(['channel', 'everyone', 'here']).not.toContain(u);
        }
        for (const c of m.channelNames) expect(c).toBe(c.toLowerCase());
        expect(new Set(m.usernames).size).toBe(m.usernames.length);
      }),
      RUNS,
    );
  });

  it('mentions inside code are ignored', () => {
    fc.assert(
      fc.property(fc.stringMatching(/^[a-z][a-z0-9]{0,10}$/), (name) => {
        expect(parseMentions('`@' + name + '`').usernames).toEqual([]);
        expect(parseMentions('```\n@' + name + '\n```').usernames).toEqual([]);
      }),
      RUNS,
    );
  });

  it('stripCode never lengthens text', () => {
    fc.assert(
      fc.property(chatText, (text) => {
        expect(stripCode(text).length).toBeLessThanOrEqual(text.length);
      }),
      RUNS,
    );
  });

  it('matchesKeyword is safe for any keyword, including regex syntax', () => {
    fc.assert(
      fc.property(
        chatText,
        fc.array(fc.string({ maxLength: 20 }), { maxLength: 5 }),
        (text, kws) => {
          expect(typeof matchesKeyword(text, kws)).toBe('boolean');
        },
      ),
      RUNS,
    );
  });

  it('extractUrls returns at most max distinct http(s) URLs', () => {
    fc.assert(
      fc.property(chatText, fc.integer({ min: 0, max: 5 }), (text, max) => {
        const urls = extractUrls(text, max);
        expect(urls.length).toBeLessThanOrEqual(Math.max(max, 1));
        expect(new Set(urls).size).toBe(urls.length);
        for (const u of urls) expect(u).toMatch(/^https?:\/\/\S+$/i);
      }),
      RUNS,
    );
  });

  it('replaceShortcodes never throws', () => {
    fc.assert(
      fc.property(chatText, (text) => {
        expect(typeof replaceShortcodes(text)).toBe('string');
      }),
      RUNS,
    );
  });
});

describe('fuzz: search query', () => {
  const realDate = (s: string) =>
    !Number.isNaN(Date.parse(s + 'T00:00:00Z')) &&
    new Date(s + 'T00:00:00Z').toISOString().slice(0, 10) === s;

  it('parseSearchQuery never throws and only keeps real dates', () => {
    fc.assert(
      fc.property(chatText, (raw) => {
        const q = parseSearchQuery(raw);
        if (q.before) expect(q.before.length >= 10).toBe(true);
        if (q.after) expect(realDate(q.after)).toBe(true);
        for (const h of q.has) expect(['file', 'link', 'reaction']).toContain(h);
        for (const i of q.is) expect(['thread', 'pinned', 'saved']).toContain(i);
        for (const c of q.inChannels) expect(c).toBe(c.toLowerCase());
        for (const u of q.fromUsers) expect(u).toBe(u.toLowerCase());
      }),
      RUNS,
    );
  });

  it('treats impossible dates as free text', () => {
    for (const d of ['2026-02-30', '2026-99-99', '2026-13-01', '2026-00-10']) {
      for (const key of ['on', 'before', 'after']) {
        const q = parseSearchQuery(`${key}:${d}`);
        expect(q.before).toBeNull();
        expect(q.after).toBeNull();
        expect(q.text).toBe(`${key}:${d}`);
      }
    }
  });

  it('on:DATE covers exactly that day', () => {
    fc.assert(
      fc.property(
        fc.date({ min: new Date('1970-01-01'), max: new Date('9000-01-01'), noInvalidDate: true }),
        (d) => {
          const day = d.toISOString().slice(0, 10);
          const q = parseSearchQuery(`on:${day}`);
          expect(q.after).toBe(day);
          expect(Date.parse(q.before! + 'T00:00:00Z') - Date.parse(day + 'T00:00:00Z')).toBe(
            86_400_000,
          );
        },
      ),
      RUNS,
    );
  });
});
