import * as fs from 'node:fs';
import * as path from 'node:path';
import type { BydorConfig, Finding } from './types';

export function loadConfig(configPath: string): BydorConfig {
  const abs = path.resolve(configPath);
  if (!fs.existsSync(abs)) return { ignoreRules: [], ignorePatterns: [] };
  let raw: unknown;
  try {
    raw = JSON.parse(fs.readFileSync(abs, 'utf8'));
  } catch (e) {
    throw new Error(`Could not parse ${configPath}: ${(e as Error).message}`);
  }
  const o = (raw ?? {}) as Record<string, unknown>;
  const arr = (k: string): string[] => {
    const v = o[k];
    if (v === undefined) return [];
    if (!Array.isArray(v) || v.some((x) => typeof x !== 'string')) {
      throw new Error(`${configPath}: "${k}" must be an array of strings.`);
    }
    return v as string[];
  };
  return { ignoreRules: arr('ignoreRules'), ignorePatterns: arr('ignorePatterns') };
}

function globToRegex(g: string): RegExp {
  return new RegExp('^' + g.replace(/[.+?^${}()|[\]\\]/g, '\\$&').replace(/\*/g, '.*') + '$');
}

function patternMatches(pattern: string, text: string): boolean {
  try {
    return new RegExp(pattern, 'i').test(text);
  } catch {
    return text.toLowerCase().includes(pattern.toLowerCase());
  }
}

const ADDRESS = /^(?:(?:https?|wss?):\/\/|\/)/i;

/** What a finding lists one by one: its pages, the addresses it was found at or quotes, and its items. */
const listsOf = (f: Finding): string[][] => [
  f.routes ?? [],
  (f.location ?? '').split(' ').filter((part) => ADDRESS.test(part)),
  (f.detail.match(/https?:\/\/[^\s'"<>;,()`]+/g) ?? []).map((url) => url.replace(/[.:]+$/, '')),
  (f.items ?? []).map((i) => i.what),
].map((list) => [...new Set(list)]).filter((list) => list.length);

/**
 * A pattern hides a finding when it covers one of its lists whole, or matches its words without naming anything in a
 * list. Naming only some of the entries keeps the finding, so that nothing the pattern did not name disappears with them.
 */
function ignoredBy(pattern: string, f: Finding): boolean {
  let some = false;
  for (const list of listsOf(f)) {
    const named = list.filter((entry) => patternMatches(pattern, entry)).length;
    if (named === list.length) return true;
    some ||= named > 0;
  }
  return !some && patternMatches(pattern, `${f.location ?? ''}\n${f.title}\n${f.detail}\n${(f.routes ?? []).join('\n')}`);
}

/** ignoreRules match finding ids exactly or with `*` globs; ignorePatterns (regex, or substring if invalid) match location/title/detail. */
export function applyConfig(findings: Finding[], cfg: BydorConfig): { kept: Finding[]; ignored: number } {
  const ruleRes = cfg.ignoreRules.map(globToRegex);
  const kept = findings.filter((f) => {
    if (f.severity === 'pass') return true;
    if (ruleRes.some((r) => r.test(f.id))) return false;
    if (cfg.ignorePatterns.some((p) => ignoredBy(p, f))) return false;
    return true;
  });
  return { kept, ignored: findings.length - kept.length };
}
