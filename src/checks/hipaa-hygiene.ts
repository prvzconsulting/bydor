/** PHI hygiene for patient portals and signed-in pages. A technical pre-merge check, not a HIPAA audit. */
import type { Check, Finding } from '../types';
import { isFirstParty, onDomain } from '../utils/origin';
import { forced } from '../utils/modes';
import { hasSsn, PHI_TOKEN } from '../utils/phi-mask';
import { isPhiKey, phiEvidence, piiFields } from '../utils/sensitive';
import { redactUrl } from './secrets';

export const TRACKERS = ['connect.facebook.net', 'googletagmanager.com', 'google-analytics.com', 'doubleclick.net', 'tiktok.com', 'hotjar.com', 'mixpanel.com', 'segment.io', 'segment.com'];
const PORTAL_SEGMENT = /^(?:patients?|portal|intake|appointments?|telehealth|ehr)(?:[-_.]|$)/i;
// Everyday words as well (a "health" book category, a "charts" page), so they count only as the first part of the address.
const PORTAL_AREA = /^(?:health|medical|clinics?|charts?)$/i;

export const isPortalRoute = (url: string): boolean => {
  const parts = new URL(url).pathname.split('/').filter(Boolean);
  return parts.some((s) => PORTAL_SEGMENT.test(s)) || PORTAL_AREA.test(parts[0] ?? '');
};

/** Said wherever a cache finding is shown, so nobody has to guess why a page is a warning or only listed. */
export const CACHE_RULE = 'Bydor treats pages with patient, portal, intake, appointment, telehealth or ehr in the address, or starting /health, /medical, /clinic or /chart, as patient pages, and every page of a signed-in scan.';

/** PHI parameter names in a URL, including in a page URL passed along as a parameter (as analytics does). */
function phiParams(url: string, nested = false): string[] {
  let u: URL;
  try { u = new URL(url); } catch { return []; }
  return [...u.searchParams].flatMap(([name, value]) => [
    ...(isPhiKey(name) && !/^(?:|null|undefined)$/i.test(value) ? [name] : []),
    ...(!nested && /^https?:\/\//i.test(value) ? phiParams(value, true) : []),
  ]);
}

const safeDecode = (s: string): string => { try { return decodeURIComponent(s); } catch { return s; } };

export const checkHipaaHygiene: Check = async (ctx) => {
  const route = ctx.visits[0].url;
  const sensitiveRoute = forced(ctx, 'hipaa') || ctx.authenticated || isPortalRoute(route);
  const leaks = new Set<string>();
  const trackers = new Set<string>();
  const cacheable = new Set<string>(); // every response without no-store, in the order seen
  const patient = new Set<string>(); // those that belong to a patient page
  // On a signed-in scan the Salesforce check reports caching for community pages; two warnings for one gap would only add
  // noise. It does not look when signed out, so then this check must.
  const salesforce = ctx.authenticated && ctx.visits.some((v) => v.salesforce?.detected);

  for (const visit of ctx.visits) {
    for (const r of visit.requests) {
      const names = r.isTarget ? [] : phiParams(r.url); // the operator typed the target URL
      // The query is dropped whole: it holds the values. Only masked key names are shown.
      if (names.length) leaks.add(`${[...new Set(names)].map((n) => `${n}=${PHI_TOKEN}`).join(', ')} in ${r.method} ${redactUrl(r.url.split('?')[0])}`);
      else if (!r.isTarget && hasSsn(safeDecode(r.url))) leaks.add(`an SSN-shaped value (${PHI_TOKEN}) in ${r.method} ${redactUrl(r.url.split('?')[0])}`);
      const tracker = sensitiveRoute && TRACKERS.find((d) => onDomain(r.url, [d]));
      if (tracker) trackers.add(tracker);
    }
    for (const m of visit.consoleMessages) {
      const evidence = phiEvidence(m.text);
      if (evidence.length) leaks.add(`${evidence.join(', ')} written to the console`);
      else if (hasSsn(m.text)) leaks.add(`an SSN-shaped value (${PHI_TOKEN}) written to the console`);
    }
    if (!sensitiveRoute || salesforce) continue;
    for (const r of visit.resources) {
      if (!['document', 'xhr', 'fetch'].includes(r.resourceType) || r.status !== 200 || !/html|json/i.test(r.contentType)) continue;
      if (!isFirstParty(r.url, route) || /no-store/i.test(r.headers['cache-control'] ?? '')) continue;
      // API responses with credentials or personal data are already reported by api/cache-or-nosniff.
      if (r.resourceType !== 'document' && /\/api\/|\/graphql/i.test(new URL(r.url).pathname)) {
        let json: unknown;
        try { json = JSON.parse(r.body ?? ''); } catch { /* not JSON */ }
        if (json !== undefined && (r.requestHeaders.authorization || r.requestHeaders.cookie || r.requestHeaders['x-api-key'] || piiFields(json).length)) continue;
      }
      const url = redactUrl(r.url.split('?')[0]);
      cacheable.add(url);
      if (ctx.authenticated || isPortalRoute(visit.url) || isPortalRoute(r.url)) patient.add(url);
    }
  }

  const out: Finding[] = [];
  const add = (id: string, severity: Finding['severity'], title: string, detail: string, remediation: string) =>
    out.push({ id: `hipaa/${id}`, category: 'hipaa', severity, title, detail, remediation, location: ctx.targetUrl });
  const list = (s: Iterable<string>) => [...s].join('; ');

  if (leaks.size) {
    add('phi-in-url-or-console', 'critical', 'Patient or clinical identifiers exposed in URLs or the console', `${list(leaks)}.`,
      'Send identifiers in request bodies over HTTPS, use opaque IDs in URLs, and remove console logging of patient data.');
  }
  if (trackers.size) {
    add('third-party-tracker', 'warning', 'Third-party ad or analytics tracker on a signed-in or patient page',
      `Loaded from: ${[...trackers].sort().join(', ')}.`,
      'Remove these trackers from portal pages, or confirm a business associate agreement covers what they receive.');
  }
  const uncached = (s: Iterable<string>) => `No \`Cache-Control: no-store\` on: ${list(s)}.`;
  const others = [...cacheable].filter((url) => !patient.has(url));
  // The wording a 1.7.1 baseline holds, so that it still matches.
  const was = uncached(cacheable);
  if (patient.size) {
    add('cacheable-portal-page', 'warning', 'Signed-in or patient responses may be cached', uncached(patient),
      `Send \`Cache-Control: no-store\` on portal pages and the data they load. ${CACHE_RULE}`);
    out[out.length - 1].was = was;
  }
  if (others.length) {
    add('cacheable-portal-page', 'info', 'Other pages can be cached', uncached(others),
      `If any of these show patient details, send \`Cache-Control: no-store\` on them. ${CACHE_RULE} These are not, so they are listed for information.`);
    out[out.length - 1].was = was;
  }
  if (!out.length && sensitiveRoute) add('ok', 'pass', 'Portal PHI hygiene checks passed', 'No PHI identifiers, ad trackers or cacheable responses seen.', '—');
  return out;
};
