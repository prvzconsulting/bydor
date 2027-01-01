/** Multi-page scans: inner pages, web components, the order of findings, HIPAA caching, ignore patterns and baselines. */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import type { ServerResponse } from 'node:http';
import { buildReport, runScan } from '../src/api';
import { applyConfig } from '../src/config';
import { checkHipaaHygiene } from '../src/checks/hipaa-hygiene';
import { mergeFindings } from '../src/merge';
import { compareWithBaseline, sealEarlier, toBaseline } from '../src/baseline';
import type { CapturedResponse, Finding, ScanResult, Severity, Visit } from '../src/types';
import { buildJsonPayload } from '../src/webhook-reporter';
import { fakeContext, html, noCheckErrors, scanRoutes, serve } from './helpers';

const GOOD = {
  'content-security-policy': "default-src 'self'; script-src 'self' 'unsafe-inline'; frame-ancestors 'none'",
  'x-content-type-options': 'nosniff',
  'referrer-policy': 'no-referrer',
};
const page = (body: string, headers: Record<string, string> = GOOD, status = 200) => (_q: unknown, res: ServerResponse) =>
  html(res, `<!doctype html><html lang="en"><head><title>t</title><link rel="icon" href="data:,"></head><body>${body}</body></html>`, headers, status);
const links = (...hrefs: string[]) => hrefs.map((h) => `<a href="${h}">${h}</a> `).join('');
const without = (name: keyof typeof GOOD) => Object.fromEntries(Object.entries(GOOD).filter(([k]) => k !== name));
const paths = (f?: Finding) => (f?.routes ?? []).map((r) => new URL(r).pathname).sort();
const byId = (r: ScanResult, id: string) => r.findings.find((f) => f.id === id);

test('headers: a header left off an inner page is reported with that page and is left out of the passed list', async () => {
  const { result } = await scanRoutes({
    '/': page(links('/a', '/b', '/gone')),
    '/a': page('a', without('content-security-policy')),
    '/b': page('b', without('x-content-type-options')),
    '/gone': page('not here', {}, 404),
  }, '/', { maxPages: 10 });
  assert.deepEqual(noCheckErrors(result), []);
  assert.deepEqual(paths(byId(result, 'headers/csp-missing')), ['/a']);
  assert.deepEqual(paths(byId(result, 'headers/xcto-missing')), ['/b']);
  // /a has no CSP, so nothing stops framing there either.
  assert.deepEqual(paths(byId(result, 'headers/xfo-missing')), ['/a']);
  // An error page is not judged.
  assert.ok(result.findings.filter((f) => /^headers\/.*-(missing|weak)$/.test(f.id)).every((f) => !paths(f).includes('/gone') || f.id === 'headers/hsts-missing'));
  const passed = byId(result, 'headers/ok')!.detail;
  assert.ok(!/CSP|X-Content-Type|X-Frame/.test(passed), passed);
  assert.match(passed, /Referrer-Policy/);
});

test('headers: pages that all send them pass, and a query string on a listed route is masked', async () => {
  const { result } = await scanRoutes({ '/': page(links('/a?token=abc123def456ghi7')), '/a': page('a', without('referrer-policy')) }, '/', { maxPages: 5 });
  const f = byId(result, 'headers/referrer-policy-missing')!;
  assert.deepEqual(paths(f), ['/a']);
  assert.ok(!JSON.stringify(f).includes('abc123def456ghi7'), 'the token is masked');
  const clean = await scanRoutes({ '/': page(links('/a')), '/a': page('a') }, '/', { maxPages: 5 });
  assert.match(byId(clean.result, 'headers/ok')!.detail, /CSP.*X-Frame-Options.*X-Content-Type-Options.*Referrer-Policy/);
});

const HOST = 'https://preview.example';
const header = (pathnames: string[], id = 'headers/csp-missing'): Finding => ({
  id, category: 'headers', severity: 'warning', title: 'CSP missing', detail: 'No CSP.', remediation: 'Send it.', check: 'headers',
  routes: pathnames.map((p) => `${HOST}${p}`),
});
const scanned = (findings: Finding[], pathnames = ['/', '/a']): ScanResult =>
  ({ targetUrl: `${HOST}/`, pages: pathnames.map((p) => `${HOST}${p}`), findings, durationMs: 1, ignoredCount: 0 });
const states = (r: ScanResult) => r.baseline!.entries.map((e) => `${e.state}:${e.pages.join(',')}`).sort();

test('baseline: a header missing on an inner page is not called gone until that page is read again', () => {
  const base = toBaseline(scanned([header(['/a'])]));
  assert.deepEqual(states(compareWithBaseline(scanned([], ['/']), base)), ['not-rechecked:/a']);
  assert.deepEqual(states(compareWithBaseline(scanned([]), base)), ['not-found:/a']);
});

test('baseline: an old baseline that knew the start page lacked a header still knows it on inner pages', () => {
  const old = toBaseline(scanned([header(['/'])], ['/']));
  const now = compareWithBaseline(scanned([header(['/', '/a'])]), old);
  assert.equal(now.findings[0].baseline, 'known');
  // The start page was fixed but another page was not: the site still has the problem.
  const half = compareWithBaseline(scanned([header(['/a'])]), old);
  assert.equal(half.findings[0].baseline, 'known');
  assert.deepEqual(states(half), ['still-present:whole site']);
});

test('baseline: a header first missing on an inner page is new', () => {
  const base = toBaseline(scanned([]));
  assert.equal(compareWithBaseline(scanned([header(['/a'])]), base).findings[0].baseline, 'new');
});

const shadow = (inner: string) => `<x-card></x-card><script>customElements.define('x-card', class extends HTMLElement { connectedCallback() {
  this.attachShadow({ mode: 'open' }).innerHTML = ${JSON.stringify(inner)}; } });</script>`;

test('web components: a broken image inside a shadow root, two deep, is found', async () => {
  const nested = `<x-deep></x-deep>`;
  const { result } = await scanRoutes({
    '/': page(`${shadow(nested)}<script>customElements.define('x-deep', class extends HTMLElement { connectedCallback() {
      this.attachShadow({ mode: 'open' }).innerHTML = '<img src="/nope.png" loading="lazy" alt="plan" width="40" height="40">'; } });</script>`),
  }, '/');
  assert.match(byId(result, 'layout/broken-images-desktop')?.detail ?? byId(result, 'layout/broken-images')?.detail ?? '', /nope\.png/);
});

test('web components: links inside a shadow root are followed, and unsafe ones there are never requested', async () => {
  const unsafe = ['/logout', '/account/delete', '/cart/add?item=1', '/file.zip'];
  const { result, fixture } = await scanRoutes({
    '/': page(shadow(links('/inside', ...unsafe) + '<a href="https://elsewhere.invalid/x">other</a><a href="/export" download>get</a>')),
    '/inside': page('inside'),
  }, '/', { maxPages: 10 });
  assert.ok(result.pages.some((p) => new URL(p).pathname === '/inside'));
  assert.equal(result.pages.length, 2);
  const asked = fixture.hits.map((h) => h.url);
  for (const url of [...unsafe, '/export']) assert.ok(!asked.includes(url), `${url} was requested`);
  assert.ok(fixture.hits.every((h) => h.method === 'GET' || h.method === 'HEAD'));
});

// A page that behaves like UI5 whose server does not have RecordReplay.
const ui5 = (preloaded: boolean) => page(`<script>
  window.sap = { ui: { version: '1.120.0', getCore: function () { return { getUIDirty: function () { return false; } }; } } };
  window.sap.ui.require = function (a, cb) {
    if (typeof a === 'string') return ${preloaded ? "{}" : 'undefined'};
    console.error("failed to load JavaScript resource: sap/ui/test/RecordReplay.js");
    setTimeout(function () { throw new Error("failed to load 'sap/ui/test/RecordReplay.js' from /resources: script load error"); }, 0);
  };
  console.error('our own checkout failed');
  ${preloaded ? "console.error('failed to load JavaScript resource: sap/ui/test/RecordReplay.js');" : ''}
</script>`);
const errors = (r: ScanResult) => r.findings.filter((f) => f.id.startsWith('layout/console-errors')).map((f) => f.detail).join('\n');

test('Fiori: errors from the RecordReplay request Bydor makes are left out; the site’s errors stay', async () => {
  const { result } = await scanRoutes({ '/': ui5(false) }, '/', { framework: 'fiori' });
  assert.match(errors(result), /our own checkout failed/);
  assert.doesNotMatch(errors(result), /RecordReplay/);
});

test('Fiori: when Bydor did not ask for RecordReplay, errors about it are reported', async () => {
  const { result } = await scanRoutes({ '/': ui5(true) }, '/', { framework: 'fiori' });
  assert.match(errors(result), /RecordReplay/);
});

test('report: of equally serious findings, leaked secrets come first', () => {
  const f = (id: string, severity: Severity): Finding => ({ id, category: id.split('/')[0] as Finding['category'], severity, title: id, detail: 'd', remediation: 'r' });
  const r = buildReport(scanned([f('a11y/wcag-violation', 'critical'), f('layout/main-status', 'critical'), f('api/unauth-endpoint', 'critical'),
    f('secrets/stripe-secret-key', 'critical'), f('headers/csp-missing', 'warning')]));
  assert.deepEqual(r.findings.map((x) => x.id), ['secrets/stripe-secret-key', 'api/unauth-endpoint', 'a11y/wcag-violation', 'layout/main-status', 'headers/csp-missing']);
  assert.match(r.plainSummary, /Start with: secrets\/stripe-secret-key\./);
});

const SITE_URL = 'https://care.test';
const got = (path: string, type: 'document' | 'fetch' = 'document', headers: Record<string, string> = {}): CapturedResponse => ({
  url: SITE_URL + path, method: 'GET', status: 200, resourceType: type, contentType: type === 'document' ? 'text/html' : 'application/json',
  headers, setCookies: [], requestHeaders: {}, viewport: 'desktop', body: '{}',
});
const hipaa = async (pages: Record<string, CapturedResponse[]>, authenticated = false) => {
  const visits = Object.entries(pages).map(([path, resources]) => fakeContext(SITE_URL + path, { resources }).visits[0] as Visit);
  const ctx = fakeContext(SITE_URL + Object.keys(pages)[0], {});
  return checkHipaaHygiene({ ...ctx, visits, authenticated, compliance: { auto: false, modules: ['hipaa'] } } as typeof ctx);
};
const listed = (findings: Finding[], severity: Severity) =>
  findings.filter((f) => f.id === 'hipaa/cacheable-portal-page' && f.severity === severity).map((f) => f.detail).join(' ');

test('hipaa caching: a warning for patient pages, information for the rest', async () => {
  const f = await hipaa({
    '/blog': [got('/blog'), got('/api/news', 'fetch'), got('/api/patients', 'fetch'), got('/shared', 'fetch')],
    '/patient/home': [got('/patient/home'), got('/api/summary', 'fetch'), got('/shared', 'fetch')],
    '/results': [got('/results'), got('/safe', 'document', { 'cache-control': 'no-store' })],
  });
  // Patient by its own address, or by the page that loaded it; one loaded by both is a warning, once.
  for (const p of ['/patient/home', '/api/summary', '/api/patients', '/shared']) assert.ok(listed(f, 'warning').includes(p), p);
  for (const p of ['/blog', '/api/news', '/results']) {
    assert.ok(listed(f, 'info').includes(p), p);
    assert.ok(!listed(f, 'warning').includes(p), p);
  }
  assert.ok(!listed(f, 'info').includes('/shared'));
  assert.ok(!(listed(f, 'warning') + listed(f, 'info')).includes('/safe'));
  for (const x of f) assert.match(x.remediation, /patient, portal, intake, appointment, telehealth or ehr/);
});

test('hipaa caching: public pages alone do not change the verdict; a signed-in scan warns about every page', async () => {
  const open = await hipaa({ '/blog': [got('/blog')] });
  assert.deepEqual(open.map((f) => f.severity), ['info']);
  assert.equal(buildReport(scanned(open)).verdict, 'pass');
  const signedIn = await hipaa({ '/blog': [got('/blog')] }, true);
  assert.deepEqual(signedIn.map((f) => f.severity), ['warning']);
});

// What 1.7.1 saved: one warning that listed every page, public or not.
const before = (...p: string[]): Finding => ({
  id: 'hipaa/cacheable-portal-page', category: 'hipaa', severity: 'warning', title: 't', remediation: 'r',
  detail: `No \`Cache-Control: no-store\` on: ${p.map((x) => SITE_URL + x).join('; ')}.`,
});
const care = (findings: Finding[]): ScanResult => ({ targetUrl: `${SITE_URL}/blog`, pages: [`${SITE_URL}/blog`], findings, durationMs: 1, ignoredCount: 0 });

test('hipaa caching: a baseline saved before the split still matches, and nothing listed as information is called gone', async () => {
  const mixed = await hipaa({ '/blog': [got('/blog'), got('/patient/home', 'fetch')] });
  const after = compareWithBaseline(care(sealed(mixed)), toBaseline(care([before('/blog', '/patient/home')])));
  assert.equal(after.findings.find((f) => f.severity === 'warning')!.baseline, 'known');
  assert.deepEqual(after.baseline!.entries.map((e) => e.state), ['still-present']);

  const open = await hipaa({ '/blog': [got('/blog')] });
  const downgraded = compareWithBaseline(care(sealed(open)), toBaseline(care([before('/blog')])));
  assert.deepEqual(downgraded.baseline!.entries.map((e) => e.state), ['still-present']);

  // A patient page that was not in the baseline is still new.
  const grown = await hipaa({ '/blog': [got('/blog'), got('/patient/home', 'fetch'), got('/patient/bills', 'fetch')] });
  const more = compareWithBaseline(care(sealed(grown)), toBaseline(care([before('/blog', '/patient/home')])));
  assert.equal(more.findings.find((f) => f.severity === 'warning')!.baseline, 'new');
});

// What the scanner does to a page check's findings before anything else sees them.
const sealed = (findings: Finding[], route = `${SITE_URL}/blog`) => findings.map((f) => sealEarlier({ ...f, routes: [route] }, route));

test('hipaa caching: an unchanged 1.7.1 baseline still matches after pages are merged, and after their reports are', async () => {
  const a = `${SITE_URL}/patient/a`;
  const b = `${SITE_URL}/blog`;
  const at = (findings: Finding[]): ScanResult => ({ targetUrl: a, pages: [a, b], findings, durationMs: 1, ignoredCount: 0 });
  const old = (route: string, ...p: string[]): Finding => ({ ...before(...p), routes: [route] });
  const saved = toBaseline(at(mergeFindings([old(a, '/patient/a'), old(b, '/blog', '/patient/x')], 2)));
  const one = sealed(await hipaa({ '/patient/a': [got('/patient/a')] }), a);
  const two = sealed(await hipaa({ '/blog': [got('/blog'), got('/patient/x', 'fetch')] }), b);
  const marks = (findings: Finding[]) => compareWithBaseline(at(findings), saved).findings.map((f) => `${f.severity}:${f.baseline ?? '-'}`).sort();
  assert.deepEqual(marks(mergeFindings([...one, ...two], 2)), ['info:-', 'warning:known']);
  // Bydor Web builds a report for each page and merges those.
  const reports = [...buildReport(at(one)).findings, ...buildReport(at(two)).findings];
  assert.deepEqual(marks(mergeFindings(reports, 2)), ['info:-', 'warning:known']);

  // A page that gained a patient file is still new, even when another page's old text matches the baseline.
  const grown = sealed(await hipaa({ '/blog': [got('/blog'), got('/patient/x', 'fetch'), got('/patient/y', 'fetch')] }), b);
  assert.deepEqual(marks(mergeFindings([...one, ...grown], 2)), ['info:-', 'warning:new']);
});

test('hipaa caching: the scanner passes on fingerprints of the old text, never the text', async () => {
  const { result } = await scanRoutes({ '/patient': page('p 123-45-6789') }, '/patient', { framework: 'hipaa' });
  const f = byId(result, 'hipaa/cacheable-portal-page')!;
  assert.equal(f.was, undefined);
  assert.equal(f.earlier?.length, 1);
  assert.match(f.earlier![0].hash, /^[0-9a-f]{16}$/);
  const report = buildReport(result);
  assert.ok(!JSON.stringify([report, buildJsonPayload(result, 'critical')]).includes('"was"'));
  const saved = toBaseline({ ...result, findings: [{ ...f, earlier: undefined, detail: `No \`Cache-Control: no-store\` on: ${f.routes![0]}.` }] });
  assert.equal(byId(compareWithBaseline(result, saved), 'hipaa/cacheable-portal-page')!.baseline, 'known');
});

test('headers: ignoring one page keeps the same problem on the others', async () => {
  const routes = { '/': page(links('/a', '/legacy'), without('referrer-policy')), '/a': page('a'), '/legacy': page('l', without('referrer-policy')) };
  const run = (...ignorePatterns: string[]) => scanRoutes(routes, '/', { maxPages: 5, config: { ignoreRules: [], ignorePatterns } });
  const both = await run();
  assert.deepEqual(paths(byId(both.result, 'headers/referrer-policy-missing')), ['/', '/legacy']);
  const one = await run('/legacy');
  const f = byId(one.result, 'headers/referrer-policy-missing')!;
  assert.deepEqual(paths(f), ['/']);
  assert.ok(!f.location!.includes('legacy'), f.location);
  assert.ok(one.result.ignoredCount >= 1);
});

test('hipaa caching: on Salesforce it stays quiet only when the Salesforce check reports caching, which is signed in', async () => {
  const run = async (authenticated: boolean) => {
    const ctx = fakeContext(`${SITE_URL}/s/`, { resources: [got('/s/')], salesforce: { detected: true } as Visit['salesforce'] }, { authenticated, compliance: { auto: false, modules: ['hipaa'] } });
    return checkHipaaHygiene(ctx);
  };
  assert.match(listed(await run(false), 'info'), /\/s\//);
  assert.equal((await run(false)).some((f) => f.id === 'hipaa/ok'), false);
  assert.equal((await run(true)).some((f) => f.id === 'hipaa/cacheable-portal-page'), false);
});

test('ignore patterns: naming some of what a finding lists keeps it; naming all of it, or its words, hides it', () => {
  const at = (p: string) => `${HOST}${p}`;
  const cache: Finding = { id: 'api/cache-or-nosniff', category: 'api', severity: 'warning', title: 'May be cached', remediation: 'r',
    detail: `No \`Cache-Control: no-store\` on: ${at('/api/a')}, ${at('/api/legacy')}`, location: `${at('/api/a')} ${at('/api/legacy')}`, routes: [at('/api/a'), at('/api/legacy')] };
  const hidden = (f: Finding, ...ignorePatterns: string[]) => applyConfig([f], { ignoreRules: [], ignorePatterns }).ignored === 1;
  assert.equal(hidden(cache, '/legacy'), false);
  assert.equal(hidden(cache, '/api/'), true);
  assert.equal(hidden(cache, 'May be cached'), true);
  // A list that is only in the text, as the HIPAA one is.
  const hipaaList: Finding = { ...cache, id: 'hipaa/cacheable-portal-page', category: 'hipaa', location: at('/'), routes: [at('/')], detail: `No no-store on: ${at('/a')}; ${at('/legacy')}.` };
  assert.equal(hidden(hipaaList, '/legacy'), false);
  // Lines with no address in them, as console errors are.
  const errors: Finding = { ...cache, location: at('/'), routes: [at('/')], detail: 'boom\nbang', items: [{ what: 'boom' }, { what: 'bang' }] };
  assert.equal(hidden(errors, 'boom'), false);
  assert.equal(hidden(errors, 'boom|bang'), true);
  // One page only: naming it hides what is on it, as before.
  assert.equal(hidden({ ...errors, items: undefined }, 'preview\\.example/$'), true);
});

test('hipaa: the passed line shows only when the check lists nothing on any page', () => {
  const f = (id: string, severity: Severity, p: string): Finding => ({ id, category: 'hipaa', severity, title: id, detail: 'd', remediation: 'r', routes: [`${SITE_URL}${p}`] });
  const ok = f('hipaa/ok', 'pass', '/patient/a');
  assert.deepEqual(mergeFindings([ok, f('hipaa/cacheable-portal-page', 'info', '/blog')], 2).map((x) => x.id), ['hipaa/cacheable-portal-page']);
  assert.deepEqual(mergeFindings([ok], 2).map((x) => x.id), ['hipaa/ok']);
});

test('cookies: the finding lists the page that set the cookie, and a 1.7.1 baseline matches', async () => {
  const { result } = await scanRoutes({ '/': page(links('/a')), '/a': page('a', { ...GOOD, 'set-cookie': 'pref=1; Path=/' } as Record<string, string>) }, '/', { maxPages: 5 });
  const f = byId(result, 'headers/cookie-flags')!;
  assert.equal(f.detail, 'The cookie is set without: HttpOnly, SameSite.');
  assert.deepEqual(paths(f), ['/a']);
  // The form a 1.7.1 baseline holds.
  const saved = toBaseline({ ...result, findings: [{ ...f, earlier: undefined, detail: `Set-Cookie from ${result.targetUrl} lacks: HttpOnly, SameSite.` }] });
  const after = compareWithBaseline(result, saved);
  assert.equal(byId(after, 'headers/cookie-flags')!.baseline, 'known');
  assert.ok(after.baseline!.entries.filter((e) => e.rule === 'headers/cookie-flags').every((e) => e.state === 'still-present'));
});

test('entryOrigins: a start page that ends up on another site stops the scan unless that site is allowed', async () => {
  const other = await serve((_q, res) => html(res, '<!doctype html><title>Other</title><h1>Other</h1>'));
  const moved = await serve((_q, res) => { res.writeHead(302, { location: `${other.origin}/` }); res.end(); });
  try {
    const run = (entryOrigins: string[]) => runScan({ targetUrl: `${moved.origin}/`, framework: 'web', entryOrigins, fast: true });
    await assert.rejects(run([moved.origin]), /which is not approved/);
    assert.equal((await run([moved.origin, other.origin])).pages.length, 1);
  } finally { await moved.close(); await other.close(); }
});

test('headers: a start page answered with a server error is not judged, and nothing is called fixed', async () => {
  const good = await scanRoutes({ '/': page('home', without('content-security-policy')) }, '/');
  const saved = toBaseline(good.result);
  const { result } = await scanRoutes({ '/': page('starting up', {}, 502) }, '/');
  assert.ok(byId(result, 'layout/main-status'));
  assert.deepEqual(result.findings.filter((f) => /^headers\/.*-(missing|weak)$/.test(f.id)), []);
  assert.doesNotMatch(byId(result, 'headers/ok')?.detail ?? '', /CSP|X-Frame|X-Content-Type|Referrer/);
  // The two runs are on different ports; a baseline keeps no host.
  const entry = compareWithBaseline(result, saved).baseline!.entries.find((e) => e.rule === 'headers/csp-missing')!;
  assert.equal(entry.state, 'not-rechecked');
  const cookie: Finding = { id: 'headers/cookie-flags', category: 'headers', severity: 'warning', title: 't', detail: 'd', remediation: 'r', routes: [`${HOST}/`] };
  const down: Finding = { id: 'layout/main-status', category: 'layout', severity: 'critical', title: 't', detail: 'd', remediation: 'r', routes: [`${HOST}/`] };
  assert.deepEqual(states(compareWithBaseline(scanned([down], ['/']), toBaseline(scanned([cookie], ['/'])))), ['not-rechecked:whole site']);
});
