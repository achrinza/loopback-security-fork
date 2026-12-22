// SPDX-FileCopyrightText: LoopBack Contributors
// SPDX-License-Identifier: MIT

// Advisory → CVE record, format 5.2 (https://github.com/CVEProject/cve-schema)
//
// Only the CNA container carries our data; the envelope around it is what
// the OpenJS CNA tools send (https://github.com/UlisesGascon/openjs-cna-tools),
// so the file can go straight to `openjs-cna-experimental publish`.

import semver from 'semver';
import {config} from '../../config.ts';
import {cpeName} from '../cpe.ts';
import type {
  Advisory,
  AffectedPackage,
  AffectedRange,
  Cna,
  Credit,
  Reference,
  Role,
} from '../types.ts';
import {cvssV3Object} from './csaf-common.ts';
import {upgradeAdvice} from '../upgrades.ts';

export function renderCve(advisory: Advisory, cna: Cna) {
  const {orgId} = config.cnas[cna];
  return {
    dataType: 'CVE_RECORD',
    dataVersion: '5.2',
    // Without a CVE id yet, the id given to `publish` is the only one.
    cveMetadata: advisory.cve
      ? {cveId: advisory.cve, assignerOrgId: orgId, state: 'PUBLISHED'}
      : undefined,
    containers: {cna: cnaContainer(advisory, cna)},
  };
}

function cnaContainer(advisory: Advisory, cna: Cna) {
  return {
    providerMetadata: {orgId: config.cnas[cna].orgId},
    title: advisory.summary.slice(0, 256),
    datePublic: advisory.revisions[0].date,
    descriptions: [description(advisory.description)],
    affected: advisory.packages.map(affected),
    cpeApplicability: [{nodes: advisory.packages.map(cpeNode)}],
    problemTypes: [{descriptions: advisory.cwe.all.map(problemType)}],
    metrics: [metric(advisory)],
    solutions: [description(solution(advisory))],
    workarounds: advisory.workaround
      ? [description(advisory.workaround)]
      : undefined,
    credits: advisory.credits.length ? advisory.credits.map(credit) : undefined,
    references: references(advisory),
    x_generator: {engine: 'loopbackio/security advisory generator'},
  };
}

// ---------------------------------------------------------------------------
// Text
// ---------------------------------------------------------------------------

/**
 * CVE text is shown as is by cve.org and NVD, so `value` is plain text; the
 * Markdown original travels along as supporting media, as the OpenJS CNA
 * tools do.
 */
function description(markdown: string) {
  const plain = plainText(markdown);
  return {
    lang: 'en',
    value: plain,
    supportingMedia:
      plain === markdown
        ? undefined
        : [{type: 'text/markdown', base64: false, value: markdown}],
  };
}

/** Just enough Markdown removal for our own advisory prose. */
function plainText(markdown: string): string {
  return markdown
    .replace(/^```.*$\n?/gm, '')
    .replace(/`([^`]+)`/g, '$1')
    .replace(/\[([^\]]+)\]\([^)]+\)/g, '$1')
    .replace(/\*\*([^*]+)\*\*/g, '$1')
    .replace(/\n{3,}/g, '\n\n')
    .trim();
}

/** The fix in words, then the upgrade for each fixed range. */
function solution(advisory: Advisory): string {
  const upgrades = advisory.packages.flatMap(pkg =>
    pkg.ranges.map(range => upgradeAdvice(pkg, range)),
  );
  return [advisory.fix, ...upgrades].filter(Boolean).join('\n\n');
}

// ---------------------------------------------------------------------------
// Affected products
// ---------------------------------------------------------------------------

/** One entry per npm package, its ranges as semver versions. */
function affected(pkg: AffectedPackage) {
  return {
    vendor: config.productTreeRoot.vendor,
    product: pkg.name,
    collectionURL: config.npmRegistry,
    packageName: pkg.name,
    repo: pkg.ranges.find(r => r.repo)?.repo,
    cpes: [cpeName(pkg.name, '*')],
    defaultStatus: 'unaffected',
    versions: pkg.ranges.flatMap(versionsByMajor),
  };
}

/**
 * One entry per major version, so `version` and `lessThan` never span majors
 * (the OpenJS CNA reviewer flags that as a likely typo). A major without the
 * fix ends at `<major>.*`, CVE's "the rest of this major", so a later
 * release on an old major counts as affected until a range says otherwise.
 */
function versionsByMajor(range: AffectedRange) {
  const majors = groupByMajor(range.affectedVersions);
  const fixedMajor = range.fixed && semver.major(range.fixed);
  return majors.map((versions, i) => {
    const first = versions[0];
    const major = semver.major(first);
    const isLast = i === majors.length - 1;
    // An unmaintained line ends exactly at its last affected version.
    if (isLast && range.lastAffected) {
      return {
        version: first,
        status: 'affected',
        versionType: 'semver',
        lessThanOrEqual: range.lastAffected,
      };
    }
    const lessThan =
      major === fixedMajor
        ? range.fixed
        : isLast && !range.fixed
          ? '*'
          : `${major}.*`;
    return {
      version: first,
      status: 'affected',
      versionType: 'semver',
      lessThan,
    };
  });
}

/** Sorted versions → runs of the same major. */
function groupByMajor(versions: string[]): string[][] {
  const runs: string[][] = [];
  for (const v of versions) {
    const run = runs.at(-1);
    if (run && semver.major(run[0]) === semver.major(v)) run.push(v);
    else runs.push([v]);
  }
  return runs;
}

/** The same ranges as CPE matches, the shape NVD itself uses. */
function cpeNode(pkg: AffectedPackage) {
  return {
    operator: 'OR',
    negate: false,
    cpeMatch: pkg.ranges.map(range => ({
      vulnerable: true,
      criteria: cpeName(pkg.name, '*'),
      versionStartIncluding:
        range.introduced === '0' ? undefined : range.introduced,
      versionEndExcluding: range.fixed,
      versionEndIncluding: range.lastAffected,
    })),
  };
}

// ---------------------------------------------------------------------------
// Weakness, severity, credits
// ---------------------------------------------------------------------------

function problemType(cwe: Advisory['cwe']['all'][number]) {
  return {
    lang: 'en',
    type: 'CWE',
    cweId: cwe.id,
    description: `${cwe.id}: ${cwe.name}`,
  };
}

/** The CVSS vector when there is one, else the severity in words. */
function metric(advisory: Advisory) {
  if (!advisory.cvss) {
    const level = advisory.severity;
    return {
      format: 'other',
      other: {
        type: 'Textual description of severity',
        content: {text: level.charAt(0).toUpperCase() + level.slice(1)},
      },
    };
  }
  const key = advisory.cvss.version === '3.1' ? 'cvssV3_1' : 'cvssV3_0';
  return {format: 'CVSS', [key]: cvssV3Object(advisory.cvss)};
}

/** CVE spells OSV's credit types with spaces: `remediation developer`. */
function credit(c: Credit) {
  return {lang: 'en', value: c.label, type: c.type?.replace(/_/g, ' ')};
}

// ---------------------------------------------------------------------------
// References
// ---------------------------------------------------------------------------

/**
 * Our published copies, then the rest. Links to this CVE's own record on
 * cve.org and NVD would point at the record itself.
 */
function references(advisory: Advisory) {
  const own = [
    advisory.selfLinks.html,
    advisory.selfLinks.csaf,
    advisory.selfLinks.osv,
  ].map(url => ({url, tags: ['vendor-advisory']}));
  const others = advisory.references
    .filter(ref => !(advisory.cve && isCveRecordOf(ref.url, advisory.cve)))
    .map(reference);
  return [...own, ...others];
}

function isCveRecordOf(url: string, cve: string): boolean {
  return (
    url === `https://www.cve.org/CVERecord?id=${cve}` ||
    url === `https://nvd.nist.gov/vuln/detail/${cve}`
  );
}

function reference(ref: Reference) {
  const tag = referenceTag(ref);
  return {url: ref.url, name: ref.summary, tags: tag ? [tag] : undefined};
}

/** CVE's reference tags have no match for `introduced`, `detection` or `web`. */
function referenceTag(ref: Reference): string | undefined {
  // A repository's own security advisory is written by its maintainers.
  if (ref.role === 'advisory' && /\/security\/advisories\//.test(ref.url)) {
    return 'vendor-advisory';
  }
  const tags: Partial<Record<Role, string>> = {
    advisory: 'third-party-advisory',
    fix: 'patch',
    report: 'issue-tracking',
    discussion: 'issue-tracking',
    article: 'technical-description',
    evidence: 'exploit',
    package: 'product',
  };
  return tags[ref.role];
}
