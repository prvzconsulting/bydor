/**
 * What the scanner says when the site does not answer with its own page: errors, rate limits, refusals, redirects to
 * another site and lost sign-ins. It must report what happened, judge nothing it did not see and show nothing as passed.
 * Every new way a site can answer belongs here.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import type { ServerResponse } from 'node:http';
import { compareWithBaseline, toBaseline } from '../src/baseline';
import type { ScanResult } from '../src/types';
import { html, scanRoutes, serve } from './helpers';

const GOOD = {
  'content-security-policy': "default-src 'self'; script-src 'self' 'unsafe-inline'; frame-ancestors 'none'",
  'x-content-type-options': 'nosniff',
  'referrer-policy': 'no-referrer',
};
const doc = (body: string) => `<!doctype html><html lang="en"><head><title>t</title><link rel="icon" href="data:,"></head><body><main><h1>t</h1>${body}</main></body></html>`;
const answer = (status: number, body = 'x', headers: Record<string, string> = {}) => (_q: unknown, res: ServerResponse) => html(res, doc(body), headers, status);
const ok = (body: string) => answer(200, body, GOOD);
const links = '<a href="/a">a</a> <a href="/b">b</a>';
const opts = { framework: ['web', 'pci', 'gdpr', 'wcag', 'hipaa'] as const };

const problems = (r: ScanResult) => r.findings.filter((f) => f.severity !== 'pass').map((f) => f.id);
const passed = (r: ScanResult) => r.findings.filter((f) => f.severity === 'pass').map((f) => f.id);
const judged = (r: ScanResult) => problems(r).filter((id) => /^(?:headers\/.*-(?:missing|weak)|a11y\/|gdpr\/|payment\/|hipaa\/cacheable)/.test(id));
const scan = async (routes: Parameters<typeof scanRoutes>[0], extra: object = {}) =>
  (await scanRoutes(routes, '/', { framework: [...opts.framework], maxPages: 5, ...extra })).result;

for (const status of [401, 403, 404, 429, 500, 502, 503]) {
  test(`a start page answering HTTP ${status} is reported as that, with nothing judged and nothing passed`, async () => {
    const r = await scan({ '/': answer(status, `not the site ${links}`), '/a': ok('a') });
    assert.ok(problems(r).includes('layout/main-status'));
    assert.deepEqual(judged(r), []);
    assert.deepEqual(passed(r), []);
    assert.equal(r.pages.length, 1, 'links on an error page are not followed');
  });
}

test('secrets on an error page are still reported', async () => {
  const r = await scan({ '/': answer(500, `<script>var u = 'postgres://admin:Sup3rS3cretPw@db.internal:5432/app';</script>`) });
  assert.ok(problems(r).includes('secrets/database-uri'), problems(r).join());
});

for (const status of [429, 503]) {
  test(`an inner page answering HTTP ${status} is not judged, and the good pages still pass`, async () => {
    const r = await scan({ '/': ok(links), '/a': answer(status), '/b': ok('b') });
    const about = r.findings.filter((f) => f.severity !== 'pass' && f.routes?.some((u) => u.endsWith('/a'))).map((f) => f.id);
    assert.ok(about.every((id) => /^layout\/(?:page-unreachable|main-status|http-5xx)/.test(id)), about.join());
    assert.ok(about.length);
    if (status === 429) assert.ok(!problems(r).includes('layout/broken-link'), 'a rate limit is not a broken link');
    assert.ok(passed(r).length);
    assert.ok(r.findings.filter((f) => f.severity === 'pass').every((f) => !f.routes?.some((u) => u.endsWith('/a'))));
  });
}

test('a start page that ends on another site is not judged', async () => {
  const other = await serve((_q, res) => html(res, doc('other')));
  try {
    const r = await scan({ '/': (_q, res) => { res.writeHead(302, { location: `${other.origin}/` }); res.end(); } });
    assert.match(r.findings.map((f) => f.title).join(), /redirected to another site/);
    assert.deepEqual(judged(r), []);
    assert.deepEqual(passed(r), []);
  } finally { await other.close(); }
});

test('a signed-in scan that is shown a sign-in form, or refused with 401, says so and calls no link broken', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'bydor-answers-'));
  const state = path.join(dir, 'state.json');
  fs.writeFileSync(state, JSON.stringify({ cookies: [{ name: 'sid', value: 'abcdefgh12345678', domain: '127.0.0.1', path: '/', expires: -1, httpOnly: true, secure: false, sameSite: 'Lax' }], origins: [] }));
  try {
    const r = await scan({
      '/': ok(links),
      '/a': (_q, res) => { res.writeHead(302, { location: '/login' }); res.end(); },
      '/login': ok('<form><input type="password" aria-label="Password"></form>'),
      '/b': answer(401),
    }, { auth: { storageStatePath: state } });
    const titles = r.findings.map((f) => f.title).join(' | ');
    assert.match(titles, /showed a sign-in form/);
    assert.match(titles, /session was not accepted/);
    assert.ok(!problems(r).includes('layout/broken-link'), problems(r).join());
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

test('an address that answers with data is not judged as a web page', async () => {
  const r = await scan({ '/': (_q, res) => { res.writeHead(200, { 'content-type': 'application/json' }); res.end('{"ok":true}'); } });
  assert.deepEqual(problems(r).filter((id) => id.startsWith('a11y/') || id.startsWith('layout/')), []);
  assert.ok(!passed(r).some((id) => /^(?:a11y|gdpr|layout)\//.test(id)));
});

test('baseline: after an error page or a broken link, nothing on the page is called fixed', async () => {
  const insecure = '<form action="http://pay.invalid/x" method="post"><input name="v"><button>Pay</button></form>';
  const saved = toBaseline(await scan({ '/': ok('<a href="/checkout">c</a>'), '/checkout': ok(insecure) }));
  const down = compareWithBaseline(await scan({ '/': ok('<a href="/checkout">c</a>'), '/checkout': answer(404) }), saved);
  const gone = down.baseline!.entries.filter((e) => e.state === 'not-found' && e.pages.includes('/checkout'));
  assert.deepEqual(gone, []);
});
