// SPDX-FileCopyrightText: LoopBack Contributors
// SPDX-License-Identifier: MIT

// Published npm versions: fetching them for the cache, and picking the ones
// inside an affected range.

import semver from 'semver';
import {config} from '../config.ts';
import type {SourceAffected, VersionCache} from './types.ts';

/** Every published version of each package, with its publish time. */
export async function fetchVersionCache(
  packageNames: string[],
): Promise<VersionCache> {
  const unique = [...new Set(packageNames)].sort();
  const entries = await Promise.all(
    unique.map(async name => [name, await fetchPublishTimes(name)] as const),
  );
  return Object.fromEntries(entries);
}

async function fetchPublishTimes(
  packageName: string,
): Promise<Record<string, string>> {
  const url = `${config.npmRegistry}/${packageName.replace('/', '%2F')}`;
  const response = await fetch(url);
  if (!response.ok) throw new Error(`${url}: HTTP ${response.status}`);
  const packument = (await response.json()) as {
    versions: object;
    time: Record<string, string>;
  };

  const versions = sortVersions(Object.keys(packument.versions));
  return Object.fromEntries(versions.map(v => [v, packument.time[v]]));
}

/**
 * Versions of `range.package` from `introduced` up to, not including, `fixed`.
 * Prereleases follow node-semver: `4.0.0-alpha.3` is only in a range whose
 * bound is itself a 4.0.0 prerelease, not in `>=0.1.0 <9.0.0`.
 */
export function versionsInRange(
  range: SourceAffected,
  cache: VersionCache,
): string[] {
  const published = Object.keys(cache[range.package] ?? {});
  return sortVersions(published.filter(v => isInRange(v, range)));
}

export function isInRange(
  version: string,
  range: Pick<SourceAffected, 'introduced' | 'fixed' | 'last_affected'>,
): boolean {
  return semver.satisfies(version, semverRange(range));
}

export function rangesOverlap(
  a: Pick<SourceAffected, 'introduced' | 'fixed' | 'last_affected'>,
  b: Pick<SourceAffected, 'introduced' | 'fixed' | 'last_affected'>,
): boolean {
  return semver.intersects(semverRange(a), semverRange(b));
}

/**
 * Splits the published versions into runs of consecutive affected ones, each
 * with the version that ends it. OSV compares versions by plain semver order,
 * so this is how its ranges leave out versions node-semver excludes.
 */
export function affectedRuns(
  published: string[],
  affected: Set<string>,
): {versions: string[]; endsBefore?: string}[] {
  const runs: {versions: string[]; endsBefore?: string}[] = [];
  let current: string[] = [];
  for (const version of sortVersions(published)) {
    if (affected.has(version)) {
      current.push(version);
    } else if (current.length) {
      runs.push({versions: current, endsBefore: version});
      current = [];
    }
  }
  if (current.length) runs.push({versions: current});
  return runs;
}

/** `>=2.0.0 <2.42.0`, the node-semver form of a range. */
export function semverRange(
  range: Pick<SourceAffected, 'introduced' | 'fixed' | 'last_affected'>,
): string {
  const lower = range.introduced === '0' ? '' : `>=${range.introduced}`;
  const upper =
    range.fixed !== undefined
      ? `<${range.fixed}`
      : range.last_affected !== undefined
        ? `<=${range.last_affected}`
        : '';
  return [lower, upper].filter(Boolean).join(' ') || '*';
}

export function sortVersions(versions: string[]): string[] {
  return [...versions].sort(semver.compare);
}
