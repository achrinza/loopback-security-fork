// SPDX-FileCopyrightText: LoopBack Contributors
// SPDX-License-Identifier: MIT

// The parts of a CSAF document that are the same in 2.0 and 2.1. The two
// version-specific renderers assemble these and add what differs.

import {config} from '../../config.ts';
import {channelName} from '../references.ts';
import {npmPurl} from '../resolve.ts';
import type {
  Advisory,
  AffectedPackage,
  AffectedRange,
  Credit,
  Cvss3,
  Reference,
} from '../types.ts';

export function publisher() {
  return {...config.publisher};
}

/** The severity in words: `High`. Old advisories have nothing else. */
export function aggregateSeverity(advisory: Advisory) {
  const level = advisory.severity;
  return {text: level.charAt(0).toUpperCase() + level.slice(1)};
}

export function tracking(advisory: Advisory) {
  const {revisions} = advisory;
  return {
    current_release_date: revisions.at(-1)!.date,
    generator: {engine: {name: 'loopbackio/security advisory generator'}},
    id: advisory.id,
    initial_release_date: revisions[0].date,
    revision_history: revisions.map(r => ({
      date: r.date,
      number: String(r.number),
      summary: r.summary,
    })),
    status: advisory.status,
    version: String(revisions.at(-1)!.number),
  };
}

/**
 * One acknowledgment per credit. The report channel goes in the summary of
 * whoever found or reported the issue (credits without a type count too).
 */
export function acknowledgments(advisory: Advisory) {
  if (advisory.credits.length === 0) return undefined;
  return advisory.credits.map(credit => ({
    names: [credit.displayName],
    organization: credit.affiliation,
    summary: reportedThisWay(credit)
      ? `Reported via ${channelName(advisory.reportedVia!)}`
      : undefined,
    urls: credit.urls.length ? credit.urls : undefined,
  }));

  function reportedThisWay(credit: Credit): boolean {
    const reporterTypes = [undefined, 'finder', 'reporter'];
    return (
      advisory.reportedVia !== undefined && reporterTypes.includes(credit.type)
    );
  }
}

// ---------------------------------------------------------------------------
// References: document-level vs vulnerability-level
// ---------------------------------------------------------------------------

/** Our own published copies, then other databases' advisories and articles. */
export function documentReferences(advisory: Advisory) {
  return [
    ...selfReferences(advisory),
    ...advisory.references.filter(isDocumentLevel).map(externalReference),
  ];
}

/** Everything about this specific flaw: reports, fixes, packages. */
export function vulnerabilityReferences(advisory: Advisory) {
  return advisory.references
    .filter(r => !isDocumentLevel(r))
    .map(externalReference);
}

function isDocumentLevel(ref: Reference): boolean {
  return ref.role === 'advisory' || ref.role === 'article';
}

function selfReferences(advisory: Advisory) {
  const {title} = advisory;
  return [
    {
      category: 'self',
      summary: `${title} - CSAF Version`,
      url: advisory.selfLinks.csaf,
    },
    {
      category: 'self',
      summary: `${title} - HTML Version`,
      url: advisory.selfLinks.html,
    },
    {
      category: 'self',
      summary: `${title} - OSV Version`,
      url: advisory.selfLinks.osv,
    },
  ];
}

function externalReference(ref: Reference) {
  return {category: 'external', summary: ref.summary, url: ref.url};
}

// ---------------------------------------------------------------------------
// Product tree and product status
// ---------------------------------------------------------------------------

/** Product IDs are readable: `loopback@2.0.0`. */
function productId(packageName: string, version: string): string {
  return `${packageName}@${version}`;
}

/**
 * vendor LoopBack
 *   └ product_family LoopBack
 *       └ product_family <range.family>      e.g. "LoopBack 3"
 *           └ product_name <package>
 *               └ product_version <each affected version, plus the fix>
 */
export function productTree(
  advisory: Advisory,
  identify: IdentificationHelper,
) {
  const families = [
    ...new Set(advisory.packages.flatMap(p => p.ranges.map(r => r.family))),
  ];
  return {
    branches: [
      branch('vendor', config.productTreeRoot.vendor, [
        branch(
          'product_family',
          config.productTreeRoot.family,
          families.map(family =>
            branch(
              'product_family',
              family,
              packageBranches(advisory.packages, family, identify),
            ),
          ),
        ),
      ]),
    ],
  };
}

function packageBranches(
  packages: AffectedPackage[],
  family: string,
  identify: IdentificationHelper,
) {
  return packages
    .map(pkg => ({pkg, ranges: pkg.ranges.filter(r => r.family === family)}))
    .filter(({ranges}) => ranges.length > 0)
    .map(({pkg, ranges}) =>
      branch(
        'product_name',
        pkg.name,
        ranges
          .flatMap(range => versionsListed(range))
          .map(version => productVersion(pkg.name, version, identify)),
      ),
    );
}

/** The product tree lists every affected version and the first fixed one. */
function versionsListed(range: AffectedRange): string[] {
  return range.fixed && range.fixedAt
    ? [...range.affectedVersions, range.fixed]
    : range.affectedVersions;
}

function productVersion(
  packageName: string,
  version: string,
  identify: IdentificationHelper,
) {
  return {
    category: 'product_version',
    name: version,
    product: {
      name: `${packageName}@${version}`,
      product_id: productId(packageName, version),
      product_identification_helper: identify(
        cpe(packageName, version),
        npmPurl(packageName, version),
      ),
    },
  };
}

/** CSAF 2.0 has one `purl`; CSAF 2.1 has a `purls` list. */
export type IdentificationHelper = (cpe: string, purl: string) => object;

function branch(category: string, name: string, branches: object[]) {
  return {branches, category, name};
}

/**
 * `@loopback/rest` 9.0.0 →
 * `cpe:2.3:a:openjsf:\@loopback\/rest:9.0.0:*:*:*:*:node.js:*:*`.
 *
 * This follows NVD's own names for npm packages: the package name as is, with
 * the characters CPE reserves escaped, and `node.js` as the target software.
 */
function cpe(packageName: string, version: string): string {
  const product = escapeCpe(packageName);
  return `cpe:2.3:a:${config.cpeVendor}:${product}:${escapeCpe(version)}:*:*:*:*:node.js:*:*`;
}

/** CPE 2.3 formatted strings allow letters, digits, `_`, `-` and `.` unescaped. */
function escapeCpe(value: string): string {
  return value.replace(/[^A-Za-z0-9_.-]/g, c => `\\${c}`);
}

export function productStatus(advisory: Advisory) {
  const ranges = advisory.packages.flatMap(pkg =>
    pkg.ranges.map(range => ({pkg, range})),
  );
  const ids = (pick: (range: AffectedRange) => string[]) =>
    ranges.flatMap(({pkg, range}) =>
      pick(range).map(v => productId(pkg.name, v)),
    );
  const fixed = ids(r => (r.fixed && r.fixedAt ? [r.fixed] : []));

  return {
    first_affected: ids(r => r.affectedVersions.slice(0, 1)),
    known_affected: ids(r => r.affectedVersions),
    last_affected: ids(r => r.affectedVersions.slice(-1)),
    ...(fixed.length ? {fixed, recommended: fixed} : {}),
  };
}

export function allAffectedProductIds(advisory: Advisory): string[] {
  return advisory.packages.flatMap(pkg =>
    pkg.ranges.flatMap(range =>
      range.affectedVersions.map(v => productId(pkg.name, v)),
    ),
  );
}

/** One remediation per range (upgrade, or none available), plus any workaround. */
export function remediations(advisory: Advisory) {
  const workaround = advisory.workaround
    ? [
        {
          category: 'workaround',
          details: advisory.workaround,
          product_ids: allAffectedProductIds(advisory),
        },
      ]
    : [];
  return [...upgrades(advisory), ...workaround];
}

function upgrades(advisory: Advisory) {
  return advisory.packages.flatMap(pkg =>
    pkg.ranges.map(range => {
      const productIds = range.affectedVersions.map(v =>
        productId(pkg.name, v),
      );
      return range.fixed
        ? {
            category: 'vendor_fix',
            date: range.fixedAt,
            details: `Upgrade to \`${pkg.name}@${range.fixed}\` or later.`,
            product_ids: productIds,
          }
        : {
            category: 'none_available',
            details: 'No fix is available yet.',
            product_ids: productIds,
          };
    }),
  );
}

// ---------------------------------------------------------------------------
// Notes, IDs, CVSS
// ---------------------------------------------------------------------------

export function vulnerabilityNotes(advisory: Advisory) {
  const notes = [
    {
      audience: 'all',
      category: 'description',
      text: advisory.description,
      title: 'Description',
    },
    {
      audience: 'all',
      category: 'summary',
      text: advisory.summary,
      title: 'Summary',
    },
  ];
  if (advisory.fix) {
    notes.push({
      audience: 'all',
      category: 'details',
      text: advisory.fix,
      title: 'The fix',
    });
  }
  if (advisory.cwe.all.length > 1) {
    notes.push({
      audience: 'all',
      category: 'other',
      text: describeChain(advisory),
      title: 'CWE chain',
    });
  }
  return notes;
}

/** `CWE-190->CWE-122: Integer Overflow or Wraparound leads to Heap-based Buffer Overflow`. */
function describeChain({cwe}: Advisory): string {
  const words = cwe.steps
    .map(step => step.map(c => c.name).join(' or '))
    .join(' leads to ');
  return `${cwe.text}: ${words}`;
}

/**
 * Our own id first, then GHSA, Snyk and the like. CSAF 2.1 needs `cve` or
 * `ids` on every vulnerability, and most old advisories have no CVE.
 */
export function vulnerabilityIds(advisory: Advisory) {
  return [
    {system_name: 'LoopBack Security Advisory', text: advisory.id},
    ...advisory.otherAliases.map(a => ({system_name: a.system, text: a.id})),
  ];
}

/** The CVSS 3.x JSON object FIRST defines, as CSAF embeds it. */
export function cvssV3Object(cvss: Cvss3) {
  const m = cvss.metrics;
  const temporal =
    cvss.temporalScore === undefined
      ? {}
      : {
          exploitCodeMaturity: cvssNames.E[m.E ?? 'X'],
          remediationLevel: cvssNames.RL[m.RL ?? 'X'],
          reportConfidence: cvssNames.RC[m.RC ?? 'X'],
          temporalScore: cvss.temporalScore,
          temporalSeverity: cvss.temporalSeverity,
        };
  return {
    attackComplexity: cvssNames.AC[m.AC],
    attackVector: cvssNames.AV[m.AV],
    availabilityImpact: cvssNames.CIA[m.A],
    baseScore: cvss.baseScore,
    baseSeverity: cvss.baseSeverity,
    confidentialityImpact: cvssNames.CIA[m.C],
    integrityImpact: cvssNames.CIA[m.I],
    privilegesRequired: cvssNames.PR[m.PR],
    scope: cvssNames.S[m.S],
    userInteraction: cvssNames.UI[m.UI],
    vectorString: cvss.vector,
    version: cvss.version,
    ...temporal,
  };
}

const cvssNames: Record<string, Record<string, string>> = {
  AV: {N: 'NETWORK', A: 'ADJACENT_NETWORK', L: 'LOCAL', P: 'PHYSICAL'},
  AC: {L: 'LOW', H: 'HIGH'},
  PR: {N: 'NONE', L: 'LOW', H: 'HIGH'},
  UI: {N: 'NONE', R: 'REQUIRED'},
  S: {U: 'UNCHANGED', C: 'CHANGED'},
  CIA: {H: 'HIGH', L: 'LOW', N: 'NONE'},
  E: {
    X: 'NOT_DEFINED',
    H: 'HIGH',
    F: 'FUNCTIONAL',
    P: 'PROOF_OF_CONCEPT',
    U: 'UNPROVEN',
  },
  RL: {
    X: 'NOT_DEFINED',
    U: 'UNAVAILABLE',
    W: 'WORKAROUND',
    T: 'TEMPORARY_FIX',
    O: 'OFFICIAL_FIX',
  },
  RC: {X: 'NOT_DEFINED', C: 'CONFIRMED', R: 'REASONABLE', U: 'UNKNOWN'},
};
