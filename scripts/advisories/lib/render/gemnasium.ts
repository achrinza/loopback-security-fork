// SPDX-FileCopyrightText: LoopBack Contributors
// SPDX-License-Identifier: MIT

// Advisory → GitLab Advisory Database (Gemnasium) YAML, one per package.
// Format: https://gitlab.com/gitlab-org/security-products/gemnasium-db

import {createHash} from 'node:crypto';
import {reporters} from '../credits.ts';
import type {Advisory, AffectedPackage, AffectedRange} from '../types.ts';
import {semverRange} from '../versions.ts';

export function renderGemnasium(advisory: Advisory, pkg: AffectedPackage) {
  const fixed = pkg.ranges.flatMap(r => (r.fixed ? [r.fixed] : []));
  return {
    identifier:
      advisory.cve ??
      advisory.otherAliases.find(a => a.id.startsWith('GMS-'))?.id ??
      advisory.id,
    identifiers: [
      ...(advisory.cve ? [advisory.cve] : []),
      ...advisory.otherAliases.map(a => a.id),
      advisory.id,
    ],
    package_slug: `npm/${pkg.name}`,
    title: advisory.title,
    description: advisory.description,
    date: dateOnly(advisory.revisions.at(-1)!.date),
    pubdate: dateOnly(advisory.revisions[0].date),
    affected_range: pkg.ranges
      .map(r =>
        semverRange({
          introduced: r.introduced,
          fixed: r.fixed,
          last_affected: r.lastAffected,
        }),
      )
      // GitLab's schema has no `*`: every version is `>=0`.
      .map(range => (range === '*' ? '>=0' : range))
      .join('||'),
    fixed_versions: fixed,
    affected_versions: pkg.ranges.map(describeRange).join(', '),
    solution: solution(pkg.name, fixed),
    // GitLab's `credit` is for finding the vulnerability.
    credit:
      reporters(advisory.credits)
        .map(c => c.label)
        .join('; ') || undefined,
    urls: urls(advisory),
    // Gemnasium accepts base metrics only.
    cvss_v3: advisory.cvss?.baseVector,
    cwe_ids: advisory.cwe.all.map(c => c.id),
    uuid: stableUuid(`${advisory.selfLinks.html}#${pkg.name}`),
  };
}

/** `All versions starting from 3.0.0 before 3.26.0`, GitLab's own wording. */
function describeRange(range: AffectedRange): string {
  const from =
    range.introduced === '0'
      ? 'All versions'
      : `All versions starting from ${range.introduced}`;
  if (range.fixed) return `${from} before ${range.fixed}`;
  return range.lastAffected ? `${from} up to ${range.lastAffected}` : from;
}

function solution(packageName: string, fixed: string[]): string {
  if (fixed.length === 0) return 'No fix is available yet.';
  return `Upgrade to ${fixed.map(v => `\`${packageName}@${v}\``).join(' or ')} or later.`;
}

function urls(advisory: Advisory): string[] {
  const {csaf, html, osv} = advisory.selfLinks;
  return [csaf, html, osv, ...advisory.references.map(r => r.url)];
}

function dateOnly(isoDateTime: string): string {
  return isoDateTime.slice(0, 10);
}

/**
 * A name-based UUID (version 5, RFC 9562) in the URL namespace. The same
 * advisory and package always give the same UUID, so it never needs storing.
 */
function stableUuid(name: string): string {
  const urlNamespace = Buffer.from('6ba7b8119dad11d180b400c04fd430c8', 'hex');
  const hash = createHash('sha1').update(urlNamespace).update(name).digest();
  hash[6] = (hash[6] & 0x0f) | 0x50; // version 5
  hash[8] = (hash[8] & 0x3f) | 0x80; // RFC variant
  const hex = hash.subarray(0, 16).toString('hex');
  return [
    hex.slice(0, 8),
    hex.slice(8, 12),
    hex.slice(12, 16),
    hex.slice(16, 20),
    hex.slice(20),
  ].join('-');
}
