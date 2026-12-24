// SPDX-FileCopyrightText: LoopBack Contributors
// SPDX-License-Identifier: MIT

// Where our advisory and a GHSA disagree on a fact. Neither side is assumed
// right: some differences are deliberate, and a person decides which to fix.

import semver from 'semver';
import type {Advisory, AffectedPackage} from '../types.ts';
import type {GhsaFacts} from './lookup.ts';
import {lineDiff, normalizeText, renderGhsaText} from './text.ts';

export interface Difference {
  field: string;
  ours: string;
  ghsa: string;
  /** For long text: the lines that differ, shown instead of both sides. */
  diff?: string;
}

export function compareWithGhsa(
  advisory: Advisory,
  ghsa: GhsaFacts,
): Difference[] {
  return [
    differ('CVE', advisory.cve ?? 'none', ghsa.cve ?? 'none'),
    differ(
      'CWEs',
      sortedList(advisory.cwe.all.map(c => c.id)),
      sortedList(ghsa.cwes),
    ),
    differ(
      'CVSS',
      advisory.cvss?.baseVector ?? 'none',
      ghsa.cvssVector ? baseVector(ghsa.cvssVector) : 'none',
    ),
    differ(
      'packages',
      sortedList(advisory.packages.map(p => p.name)),
      sortedList(ghsa.packages.map(p => p.name)),
    ),
    ...advisory.packages.flatMap(pkg => compareVersions(pkg, ghsa)),
    differ(
      'credits',
      sortedList(githubCredits(advisory)),
      sortedList(ghsa.credits),
    ),
    differ('state', expectedState(advisory), ghsa.state),
    ...compareText(advisory, ghsa),
  ].filter((d): d is Difference => d !== undefined);
}

/**
 * The title and description we'd give the GHSA, from `renderGhsaText()`.
 * Whitespace GitHub adds or drops doesn't count.
 */
function compareText(advisory: Advisory, ghsa: GhsaFacts): Difference[] {
  const text = renderGhsaText(advisory);
  const summary = differ(
    'summary',
    normalizeText(text.summary),
    normalizeText(ghsa.summary),
  );
  const ours = normalizeText(text.description);
  const theirs = normalizeText(ghsa.description);
  const description: Difference | undefined =
    ours === theirs
      ? undefined
      : {
          field: 'description',
          ours: `${ours.split('\n').length} lines`,
          ghsa: `${theirs ? theirs.split('\n').length : 0} lines`,
          diff: lineDiff(ours, theirs),
        };
  return [summary, description].filter((d): d is Difference => Boolean(d));
}

/**
 * GitHub writes ranges its own way (`>= 2.0.0, < 2.40.0`) and we split ours
 * by major, so compare the releases each side calls affected.
 */
function compareVersions(pkg: AffectedPackage, ghsa: GhsaFacts): Difference[] {
  const theirRanges = ghsa.packages.filter(p => p.name === pkg.name);
  if (theirRanges.length === 0) return [];
  const ours = new Set(pkg.ranges.flatMap(r => r.affectedVersions));
  const theirs = new Set(
    pkg.publishedVersions.filter(v =>
      theirRanges.some(r => semver.satisfies(v, r.range.replace(/,/g, ' '))),
    ),
  );
  const onlyOurs = [...ours].filter(v => !theirs.has(v));
  const onlyTheirs = [...theirs].filter(v => !ours.has(v));
  if (!onlyOurs.length && !onlyTheirs.length) return [];
  return [
    {
      field: `${pkg.name} affected versions`,
      ours: `${ours.size} versions; only ours: ${sample(onlyOurs)}`,
      ghsa: `${theirs.size} versions (${theirRanges.map(r => r.range).join(' | ')}); only GHSA: ${sample(onlyTheirs)}`,
    },
  ];
}

/** Our credits that name a GitHub account, as `login:type`. */
function githubCredits(advisory: Advisory): string[] {
  return advisory.credits.flatMap(credit => {
    const login = credit.urls
      .map(u => /^https:\/\/github\.com\/([^/]+)$/.exec(u)?.[1])
      .find(Boolean);
    return login ? [`${login.toLowerCase()}:${credit.type ?? 'finder'}`] : [];
  });
}

/** A final advisory should be published on GitHub; anything else, not yet. */
function expectedState(advisory: Advisory): string {
  return advisory.status === 'final' ? 'published' : 'not published';
}

function differ(
  field: string,
  ours: string,
  ghsa: string,
): Difference | undefined {
  if (field === 'state' && ours === 'not published' && ghsa !== 'published') {
    return undefined;
  }
  return ours === ghsa ? undefined : {field, ours, ghsa};
}

/** `CVSS:3.1/AV:N/…` without temporal or environmental metrics. */
function baseVector(vector: string): string {
  const base = ['AV', 'AC', 'PR', 'UI', 'S', 'C', 'I', 'A'];
  const [prefix, ...metrics] = vector.split('/');
  return [prefix, ...metrics.filter(m => base.includes(m.split(':')[0]))].join(
    '/',
  );
}

function sortedList(values: string[]): string {
  return [...new Set(values)].sort().join(', ') || 'none';
}

function sample(versions: string[]): string {
  if (!versions.length) return 'none';
  const shown = versions.slice(0, 5).join(', ');
  return versions.length > 5
    ? `${shown} and ${versions.length - 5} more`
    : shown;
}
