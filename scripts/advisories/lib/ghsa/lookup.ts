// SPDX-FileCopyrightText: LoopBack Contributors
// SPDX-License-Identifier: MIT

// Fetching a GitHub Security Advisory, published or not, and reducing it to
// the facts we compare. Published advisories come from GitHub's public
// database, which needs no sign-in. Drafts are only visible through their
// repository, to its admins and security managers, so those go through `gh`.

import {spawnSync} from 'node:child_process';

/** What we compare. */
export interface GhsaFacts {
  id: string;
  /** The title. */
  summary: string;
  /** Markdown. */
  description: string;
  /** Where it was found. */
  source: 'public database' | `repository ${string}`;
  state: 'published' | 'withdrawn' | 'draft' | 'triage' | 'closed';
  cve?: string;
  cwes: string[];
  cvssVector?: string;
  /** npm packages only. `range` is GitHub's, e.g. `>= 2.0.0, < 2.40.0`. */
  packages: {name: string; range: string}[];
  /** `login:type`, e.g. `achrinza:remediation_developer`. */
  credits: string[];
}

export type Lookup =
  | {found: true; facts: GhsaFacts}
  /** Not a mismatch: we couldn't see the advisory, and say why. */
  | {found: false; reason: string};

/**
 * The public database first. If it doesn't have the advisory, it isn't
 * published, so ask each affected repository through `gh`.
 */
export async function lookUpGhsa(
  id: string,
  repositories: string[],
): Promise<Lookup> {
  const published = await fetchPublished(id);
  if (published !== 'not found') return published;
  return lookUpUnpublished(id, repositories);
}

async function fetchPublished(id: string): Promise<Lookup | 'not found'> {
  const url = `https://api.github.com/advisories/${id}`;
  let response: Response;
  try {
    response = await fetch(url, {
      headers: {...githubHeaders, ...authorization()},
    });
    // A stale or narrowly scoped token: the public database works without.
    if (response.status === 401) {
      response = await fetch(url, {headers: githubHeaders});
    }
  } catch (e) {
    return {found: false, reason: `couldn't reach GitHub (${String(e)})`};
  }
  if (response.status === 404) return 'not found';
  if (response.headers.get('x-ratelimit-remaining') === '0') {
    const reset = new Date(
      Number(response.headers.get('x-ratelimit-reset')) * 1000,
    );
    return {
      found: false,
      reason:
        `GitHub's rate limit is used up until ${reset.toLocaleTimeString()}` +
        '; requests signed in with `gh auth login` get a higher limit',
    };
  }
  if (!response.ok) {
    return {
      found: false,
      reason: `GitHub's advisory database answered ${response.status}`,
    };
  }
  return {found: true, facts: fromPublic(await response.json())};
}

function lookUpUnpublished(id: string, repositories: string[]): Lookup {
  const notPublished = 'not published';
  const auth = runGh(['auth', 'token']);
  if (auth.error) {
    return {
      found: false,
      reason: `${notPublished}, and \`gh\` isn't installed, so a draft can't be checked`,
    };
  }
  if (auth.status !== 0) {
    return {
      found: false,
      reason: `${notPublished}, and \`gh\` isn't signed in (run \`gh auth login\`), so a draft can't be checked`,
    };
  }
  for (const repository of repositories) {
    const result = runGh([
      'api',
      `repos/${repository}/security-advisories/${id}`,
    ]);
    if (result.status === 0) {
      return {
        found: true,
        facts: fromRepository(JSON.parse(result.stdout), repository),
      };
    }
  }
  // GitHub answers 404 both for "no such advisory" and "you may not see it".
  return {
    found: false,
    reason:
      `${notPublished}, and not visible in ${repositories.join(', ') || 'any affected repository'} ` +
      'to your `gh` account; it needs admin or security manager access, or the ID is wrong',
  };
}

/**
 * The public database needs no sign-in, but signed-in requests get a far
 * higher rate limit, so use `gh`'s token when there is one.
 */
let cachedAuthorization: {authorization?: string} | undefined;
function authorization(): {authorization?: string} {
  if (!cachedAuthorization) {
    const token = runGh(['auth', 'token']);
    cachedAuthorization =
      token.status === 0 && token.stdout.trim()
        ? {authorization: `Bearer ${token.stdout.trim()}`}
        : {};
  }
  return cachedAuthorization;
}

function runGh(args: string[]) {
  return spawnSync('gh', args, {encoding: 'utf8', timeout: 30_000});
}

const githubHeaders = {
  accept: 'application/vnd.github+json',
  'x-github-api-version': '2022-11-28',
};

// ---------------------------------------------------------------------------
// The two APIs describe the same thing in slightly different shapes.
// ---------------------------------------------------------------------------

interface ApiCommon {
  ghsa_id: string;
  summary?: string | null;
  description?: string | null;
  cve_id?: string | null;
  cvss?: {vector_string?: string | null} | null;
  cvss_severities?: {cvss_v3?: {vector_string?: string | null} | null} | null;
  vulnerabilities?: {
    package?: {ecosystem?: string; name?: string} | null;
    vulnerable_version_range?: string | null;
  }[];
}

interface PublicAdvisory extends ApiCommon {
  withdrawn_at?: string | null;
  cwes?: {cwe_id: string}[];
  credits?: {user?: {login?: string}; type?: string}[];
}

interface RepositoryAdvisory extends ApiCommon {
  state: GhsaFacts['state'];
  cwe_ids?: string[];
  credits_detailed?: {user?: {login?: string}; type?: string}[];
}

function fromPublic(data: PublicAdvisory): GhsaFacts {
  return {
    ...commonFacts(data),
    source: 'public database',
    state: data.withdrawn_at ? 'withdrawn' : 'published',
    cwes: (data.cwes ?? []).map(c => c.cwe_id),
    credits: credits(data.credits),
  };
}

function fromRepository(
  data: RepositoryAdvisory,
  repository: string,
): GhsaFacts {
  return {
    ...commonFacts(data),
    source: `repository ${repository}`,
    state: data.state,
    cwes: data.cwe_ids ?? [],
    credits: credits(data.credits_detailed),
  };
}

function commonFacts(data: ApiCommon) {
  return {
    id: data.ghsa_id,
    summary: data.summary ?? '',
    description: data.description ?? '',
    cve: data.cve_id ?? undefined,
    cvssVector:
      data.cvss_severities?.cvss_v3?.vector_string ??
      data.cvss?.vector_string ??
      undefined,
    packages: (data.vulnerabilities ?? [])
      .filter(v => v.package?.ecosystem === 'npm' && v.package.name)
      .map(v => ({
        name: v.package!.name!,
        range: v.vulnerable_version_range ?? '',
      })),
  };
}

function credits(
  list: {user?: {login?: string}; type?: string}[] = [],
): string[] {
  return list
    .filter(c => c.user?.login)
    .map(c => `${c.user!.login!.toLowerCase()}:${c.type ?? 'other'}`);
}
