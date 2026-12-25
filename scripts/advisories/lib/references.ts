// SPDX-FileCopyrightText: LoopBack Contributors
// SPDX-License-Identifier: MIT

// Turning aliases, fix commits, packages and hand-written links into one
// list of references, each with a role and a CSAF summary.

import type {
  Alias,
  Reference,
  ReportChannel,
  Role,
  Source,
  SourceReference,
} from './types.ts';

export function buildReferences(source: Source): Reference[] {
  const all = [
    ...(source.aliases?.flatMap(aliasReferences) ?? []),
    ...fixCommitReferences(source),
    ...source.affected.map(range => packageReference(range.package)),
    ...reportReferences(source),
    ...(source.references ?? []).map(handWrittenReference),
  ];
  return sortByRole(mergeByUrl(all));
}

/** Aliases other than the CVE, with the name of the database that issued each. */
export function otherAliases(aliases: string[] = []): Alias[] {
  return aliases
    .filter(a => !a.startsWith('CVE-'))
    .map(id => ({id, system: aliasSystem(id)}));
}

/** `github-issue` → "GitHub issue", for sentences. */
export function channelName(report: ReportChannel): string {
  return {
    email: 'email',
    'github-issue': 'GitHub issue',
    'github-advisory': 'GitHub security advisory',
    chat: 'chat',
    other: 'other means',
  }[report.channel];
}

function aliasSystem(id: string): string {
  if (id.startsWith('GHSA-')) return 'GitHub';
  if (id.startsWith('GMS-')) return 'GitLab';
  if (id.startsWith('SNYK-')) return 'Snyk';
  throw new Error(`unknown alias prefix: ${id}`);
}

// ---------------------------------------------------------------------------
// Where references come from
// ---------------------------------------------------------------------------

/** Each public report links to it. */
function reportReferences(source: Source): Reference[] {
  return (source.credits ?? [])
    .flatMap(credit => credit.reported_via?.url ?? [])
    .map(url => inferred(url, 'report'));
}

/** Each alias that has a well-known page links to it. GitLab's don't. */
function aliasReferences(alias: string): Reference[] {
  if (alias.startsWith('CVE-')) {
    return [
      inferred(`https://www.cve.org/CVERecord?id=${alias}`),
      inferred(`https://nvd.nist.gov/vuln/detail/${alias}`),
    ];
  }
  if (alias.startsWith('GHSA-'))
    return [inferred(`https://github.com/advisories/${alias}`)];
  if (alias.startsWith('SNYK-'))
    return [inferred(`https://security.snyk.io/vuln/${alias}`)];
  return [];
}

/**
 * Fix commits from `affected`. Their summary names the repository (see
 * `inferred`); when fixes for several ranges live in one repository, the
 * family is added so they can be told apart.
 */
function fixCommitReferences(source: Source): Reference[] {
  const withCommits = source.affected.filter(r => r.fix_commits?.length);
  const repoIsShared = (repo?: string) =>
    withCommits.filter(r => r.repo === repo).length > 1;

  return withCommits.flatMap(range => {
    const label = repoIsShared(range.repo) ? range.family : undefined;
    return range.fix_commits!.map(sha =>
      inferred(`${range.repo}/commit/${sha}`, 'fix', label),
    );
  });
}

function packageReference(packageName: string): Reference {
  return inferred(`https://www.npmjs.com/package/${packageName}`);
}

function handWrittenReference(ref: SourceReference): Reference {
  return typeof ref === 'string'
    ? inferred(ref)
    : inferred(ref.url, ref.role, ref.label);
}

// ---------------------------------------------------------------------------
// Inferring role and summary from the URL
// ---------------------------------------------------------------------------

interface UrlRule {
  pattern: RegExp;
  role: Role;
  summary: string;
}

/**
 * Known URL shapes. The summaries match the prefixes the old
 * `validate-csaf20.ts` checked, so existing documents read the same.
 */
export const urlRules: UrlRule[] = [
  {
    pattern: /^https:\/\/www\.cve\.org\/CVERecord\?id=CVE-\d{4}-\d{4,}$/,
    role: 'advisory',
    summary: 'CVE Record',
  },
  {
    pattern: /^https:\/\/nvd\.nist\.gov\/vuln\/detail\/CVE-\d{4}-\d{4,}$/,
    role: 'advisory',
    summary: 'NVD CVE Detail',
  },
  {
    pattern: /^https:\/\/github\.com\/advisories\/GHSA(-[a-z0-9]{4}){3}$/,
    role: 'advisory',
    summary: 'GitHub Security Advisory',
  },
  {
    pattern: /^https:\/\/security\.snyk\.io\/vuln\/SNYK-[A-Z0-9-]+$/,
    role: 'advisory',
    summary: 'Snyk Vulnerability Database',
  },
  {
    pattern:
      /^https:\/\/exchange\.xforce\.ibmcloud\.com\/vulnerabilities\/[1-9]\d*$/,
    role: 'advisory',
    summary: 'X-Force Vulnerability Report',
  },
  {
    pattern: /^https:\/\/github\.com\/[\w.-]+\/[\w.-]+\/commit\/[0-9a-f]{40}$/,
    role: 'fix',
    summary: 'GitHub Commit',
  },
  {
    pattern: /^https:\/\/github\.com\/[\w.-]+\/[\w.-]+\/pull\/[1-9]\d*$/,
    role: 'fix',
    summary: 'GitHub Pull Request',
  },
  {
    pattern: /^https:\/\/github\.com\/[\w.-]+\/[\w.-]+\/issues\/[1-9]\d*$/,
    role: 'report',
    summary: 'GitHub Issue',
  },
  {
    pattern:
      /^https:\/\/www\.npmjs\.com\/package\/(@[a-z0-9._-]+\/)?[a-z0-9._-]+$/,
    role: 'package',
    summary: 'NPM',
  },
];

/** Summary used when the URL matches no rule; `web` has none and needs a label. */
const roleSummaries: Record<Role, string> = {
  advisory: 'Advisory',
  report: 'Report',
  fix: 'Fix',
  introduced: 'Introducing commit',
  discussion: 'Discussion',
  article: 'Article',
  evidence: 'Proof of concept',
  detection: 'Detection',
  package: 'Package',
  web: '',
};

export function matchUrlRule(url: string): UrlRule | undefined {
  return urlRules.find(rule => rule.pattern.test(url));
}

function inferred(url: string, role?: Role, label?: string): Reference {
  const rule = matchUrlRule(url);
  const finalRole = role ?? rule?.role ?? 'web';
  const base =
    rule?.role === finalRole ? rule.summary : roleSummaries[finalRole];
  return {url, role: finalRole, summary: summarize(url, base, label)};
}

/**
 * `GitHub Commit: strongloop/loopback (LoopBack 2)` for commits, which always
 * name their repository; `<summary>: <label>` for everything else.
 */
function summarize(url: string, base: string, label?: string): string {
  const commit = /^https:\/\/github\.com\/([\w.-]+\/[\w.-]+)\/commit\//.exec(
    url,
  );
  if (commit) {
    return label
      ? `GitHub Commit: ${commit[1]} (${label})`
      : `GitHub Commit: ${commit[1]}`;
  }
  return [base, label].filter(Boolean).join(': ');
}

// ---------------------------------------------------------------------------
// Ordering
// ---------------------------------------------------------------------------

const roleOrder: Role[] = [
  'advisory',
  'report',
  'introduced',
  'fix',
  'evidence',
  'detection',
  'discussion',
  'article',
  'package',
  'web',
];

/**
 * One reference per URL. Hand-written links come last in the list, so when
 * one repeats a generated URL its role and label win.
 */
function mergeByUrl(refs: Reference[]): Reference[] {
  const byUrl = new Map<string, Reference>();
  for (const ref of refs) byUrl.set(ref.url, {...byUrl.get(ref.url), ...ref});
  return [...byUrl.values()];
}

function sortByRole(refs: Reference[]): Reference[] {
  return [...refs].sort(
    (a, b) => roleOrder.indexOf(a.role) - roleOrder.indexOf(b.role),
  );
}
