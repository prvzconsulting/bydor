# Change log

## 1.7.2 (not released)
- Security headers are checked on every page loaded. A multi-page scan can report missing headers on inner pages.
- An error, rate limit, refusal, redirect to another site or lost sign-in is reported as such. Those pages are not judged, and nothing is shown as passed when no page was received. A site that redirects to a different host name should be scanned at that address.
- A rate limit on a linked page is reported as not checked, not as a broken link.
- Each page gets 2 minutes to be checked (`--page-wait`, the `page-wait` Action input, `pageWait`). In a terminal Bydor asks whether to wait longer; a page given up on is reported and the scan carries on.
- Links and images inside web components (open shadow roots) are followed and checked, so a crawl may reach more pages.
- Fiori: errors from the `RecordReplay` request Bydor makes are left out.
- HIPAA caching: a warning for patient pages (by address) and signed-in scans; other pages are listed for information. Salesforce sites are checked on signed-out scans too.
- "HIPAA hygiene checks passed" shows only when the check lists nothing on any page.
- Of equally serious findings, leaked secrets are listed first.
- Cookie findings list the pages that set the cookie.
- `ignorePatterns`: a finding that lists several addresses or lines is hidden when a pattern covers all of them.
- `runScan` takes `entryOrigins`: the scan stops when the start page ends up on an origin that is not listed.
- Baselines saved by 1.7.1 continue to match.

## 1.7.1 (2026-12-29)
- Baseline: when two runs did not load the same pages, reports say so.
- Baseline: CORS, API and two-account problems read "not rechecked", not "not found", unless every page of the baseline was loaded again.

## 1.7.0 (2026-12-29)
- Scans a website or app from outside, read-only, and passes or blocks the release: GitHub Action, command line and `runScan(config)`.
- Reports show the verdict as a gate, down when Blocked and up when Passed, as a PR comment, HTML, PDF certificate, Markdown and JSON.
- Buttons and forms that were not tested are named once, with the pages they are on.
- Checks for web security basics, and by name for Salesforce, SAP Fiori, AI / LLM, HIPAA, PCI, GDPR, WCAG and performance.
- Baselines (fail only on new problems), listed pages, signed-in scans, a two-account check and Slack, Teams or JSON alerts.
