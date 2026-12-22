// SPDX-FileCopyrightText: LoopBack Contributors
// SPDX-License-Identifier: MIT

// Source + version cache → Advisory: every derived value filled in, so the
// renderers only have to reshape data.

import {config} from '../config.ts';
import {parseCvss} from './cvss.ts';
import {resolveCweChain} from './cwe.ts';
import {buildReferences, otherAliases} from './references.ts';
import type {
  Advisory,
  Credit,
  SourceCredit,
  AffectedPackage,
  AffectedRange,
  Revision,
  SeverityLevel,
  Source,
  SourceAffected,
  VersionCache,
} from './types.ts';
import {sortVersions, versionsInRange} from './versions.ts';

export async function resolveAdvisory(
  source: Source,
  cache: VersionCache,
): Promise<Advisory> {
  const slug = source.id.toLowerCase();
  const revisions = source.revisions.map(toRevision);
  const releaseDate = source.revisions.at(-1)!.date;

  return {
    id: source.id,
    slug,
    title: source.title,
    status: source.status,
    revisions,
    cve: source.aliases?.find(a => a.startsWith('CVE-')),
    cna: source.cna,
    otherAliases: otherAliases(source.aliases),
    cwe: await resolveCweChain(source.cwe, source.cwe_primary, releaseDate),
    cvss: source.cvss ? parseCvss(source.cvss) : undefined,
    severity: severityOf(source),
    summary: source.summary.trim(),
    description: source.description.trim(),
    fix: source.fix?.trim(),
    workaround: source.workaround?.trim(),
    credits: (source.credits ?? []).map(toCredit),
    packages: groupByPackage(source.affected, cache),
    references: buildReferences(source),
    selfLinks: {
      csaf: config.dataLink('csaf', slug),
      osv: config.dataLink('osv', slug),
      html: config.pageHost + config.pagePath(source.id),
    },
  };
}

/** The CVSS base severity wins; the schema allows only one of the two. */
function severityOf(source: Source): SeverityLevel {
  if (source.severity) return source.severity;
  const level = parseCvss(source.cvss!).baseSeverity.toLowerCase();
  // A CVSS score of 0.0 has severity NONE; that's never worth an advisory.
  return level === 'none' ? 'low' : (level as SeverityLevel);
}

function toCredit(credit: SourceCredit): Credit {
  const githubUrl = credit.github
    ? `https://github.com/${credit.github}`
    : undefined;
  const displayName = credit.name ?? `@${credit.github}`;
  return {
    displayName,
    affiliation: credit.affiliation,
    label: credit.affiliation
      ? `${displayName} (${credit.affiliation})`
      : displayName,
    urls: [credit.url, githubUrl].filter((u): u is string => u !== undefined),
    type: credit.type,
    reportedVia: credit.reported_via,
  };
}

function toRevision(revision: Source['revisions'][number]): Revision {
  return {...revision, date: `${revision.date}T00:00:00.000Z`};
}

/** Ranges of the same package end up together, in the order first written. */
function groupByPackage(
  affected: SourceAffected[],
  cache: VersionCache,
): AffectedPackage[] {
  const names = [...new Set(affected.map(a => a.package))];
  return names.map(name => ({
    name,
    purl: npmPurl(name),
    publishedVersions: sortVersions(Object.keys(cache[name] ?? {})),
    ranges: affected
      .filter(a => a.package === name)
      .map(range => toRange(range, cache)),
  }));
}

function toRange(range: SourceAffected, cache: VersionCache): AffectedRange {
  return {
    family: range.family,
    repo: range.repo,
    introduced: range.introduced,
    fixed: range.fixed,
    lastAffected: range.last_affected,
    fixedAt: range.fixed ? cache[range.package]?.[range.fixed] : undefined,
    fixCommits: range.fix_commits ?? [],
    affectedVersions: versionsInRange(range, cache),
  };
}

/** `@loopback/rest` → `pkg:npm/%40loopback/rest`, per the purl spec. */
export function npmPurl(packageName: string, version?: string): string {
  const name = packageName.replace(/^@/, '%40');
  return version ? `pkg:npm/${name}@${version}` : `pkg:npm/${name}`;
}
