// SPDX-FileCopyrightText: LoopBack Contributors
// SPDX-License-Identifier: MIT

// Advisory → OSV (https://ossf.github.io/osv-schema/)

import semver from 'semver';
import {config} from '../../config.ts';
import {affectedRuns} from '../versions.ts';
import type {
  Advisory,
  AffectedPackage,
  AffectedRange,
  Credit,
  Reference,
  Role,
} from '../types.ts';

export function renderOsv(advisory: Advisory) {
  return {
    schema_version: config.osvSchemaVersion,
    id: advisory.id,
    published: advisory.revisions[0].date,
    modified: advisory.revisions.at(-1)!.date,
    aliases: aliases(advisory),
    summary: advisory.title,
    details: details(advisory),
    severity: advisory.cvss
      ? [{type: 'CVSS_V3', score: advisory.cvss.vector}]
      : undefined,
    affected: advisory.packages.map(affectedEntry),
    references: references(advisory),
    credits: advisory.credits.map(credit),
    database_specific: databaseSpecific(advisory),
  };
}

/**
 * OSV has one free-text field, so our one-sentence summary, the fix and the
 * workaround join the description. OSV's `summary` is the short title.
 */
function details(advisory: Advisory): string {
  const sections = [
    advisory.summary,
    advisory.description,
    advisory.fix && `### The fix\n\n${advisory.fix}`,
    advisory.workaround && `### Workaround\n\n${advisory.workaround}`,
  ];
  return sections.filter(Boolean).join('\n\n');
}

function credit(c: Credit) {
  return {
    name: c.label,
    contact: c.urls.length ? c.urls : undefined,
    type: c.type?.toUpperCase(),
  };
}

function aliases(advisory: Advisory): string[] {
  return [
    ...(advisory.cve ? [advisory.cve] : []),
    ...advisory.otherAliases.map(a => a.id),
  ];
}

// ---------------------------------------------------------------------------
// affected[]
// ---------------------------------------------------------------------------

function affectedEntry(pkg: AffectedPackage) {
  return {
    package: {ecosystem: 'npm', name: pkg.name, purl: pkg.purl},
    ranges: [semverRange(pkg), ...gitRanges(pkg.ranges)],
    versions: pkg.ranges.flatMap(r => r.affectedVersions),
  };
}

/**
 * One SEMVER range of introduced/fixed pairs, built from the affected versions
 * rather than copied from the YAML. OSV compares by plain semver order, so a
 * prerelease stream node-semver leaves out (say 4.0.0-alpha.*) must end a
 * pair: `[0.1.0, 4.0.0-0)` then `[4.0.0, 9.0.0)`.
 */
function semverRange(pkg: AffectedPackage) {
  const affected = new Set(pkg.ranges.flatMap(r => r.affectedVersions));
  const startsAtZero = pkg.ranges.some(r => r.introduced === '0');
  const runs = affectedRuns(pkg.publishedVersions, affected);

  const events = runs.flatMap(({versions, endsBefore}) => {
    const first = versions[0];
    const introduced =
      startsAtZero && first === pkg.publishedVersions[0] ? '0' : first;
    return endsBefore
      ? [{introduced}, {fixed: lowestOfRelease(endsBefore)}]
      : [{introduced}];
  });
  return {type: 'SEMVER', events};
}

/** A real release ends a run as is; a prerelease ends it at `M.m.p-0`. */
function lowestOfRelease(version: string): string {
  const parsed = semver.parse(version)!;
  return parsed.prerelease.length
    ? `${parsed.major}.${parsed.minor}.${parsed.patch}-0`
    : version;
}

/**
 * One GIT range per repository. `introduced: "0"` means the start of history;
 * each fix commit ends the range on its own branch.
 */
function gitRanges(ranges: AffectedRange[]) {
  const repos = [
    ...new Set(
      ranges.filter(r => r.repo && r.fixCommits.length).map(r => r.repo!),
    ),
  ];
  return repos.map(repo => ({
    type: 'GIT',
    repo: `${repo}.git`,
    events: [
      {introduced: '0'},
      ...ranges
        .filter(r => r.repo === repo)
        .flatMap(r => r.fixCommits.map(sha => ({fixed: sha}))),
    ],
  }));
}

// ---------------------------------------------------------------------------
// references[]
// ---------------------------------------------------------------------------

function references(advisory: Advisory) {
  const self = [
    advisory.selfLinks.csaf,
    advisory.selfLinks.html,
    advisory.selfLinks.osv,
  ].map(url => ({
    type: 'ADVISORY',
    url,
  }));
  return [...self, ...advisory.references.map(osvReference)];
}

function osvReference(ref: Reference) {
  return {type: osvTypes[ref.role], url: ref.url};
}

const osvTypes: Record<Role, string> = {
  advisory: 'ADVISORY',
  report: 'REPORT',
  fix: 'FIX',
  introduced: 'INTRODUCED',
  discussion: 'DISCUSSION',
  article: 'ARTICLE',
  evidence: 'EVIDENCE',
  detection: 'DETECTION',
  package: 'PACKAGE',
  web: 'WEB',
};

// ---------------------------------------------------------------------------
// database_specific
// ---------------------------------------------------------------------------

/** OSV has no CWE field; GitHub's database uses `cwe_ids`, so we do too. */
function databaseSpecific(advisory: Advisory) {
  const {cwe} = advisory;
  return {
    cwe_ids: cwe.all.map(c => c.id),
    ...(cwe.all.length > 1 ? {cwe_chain: cwe.text} : {}),
    // OSV has no field for a severity in words; GHSA puts it here too.
    severity: advisory.severity.toUpperCase(),
  };
}
