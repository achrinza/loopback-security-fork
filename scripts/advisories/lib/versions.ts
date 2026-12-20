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

/** Versions of `range.package` from `introduced` up to, not including, `fixed`. */
export function versionsInRange(
  range: SourceAffected,
  cache: VersionCache,
): string[] {
  const published = Object.keys(cache[range.package] ?? {});
  return sortVersions(published.filter(v => isInRange(v, range)));
}

export function isInRange(
  version: string,
  range: Pick<SourceAffected, 'introduced' | 'fixed'>,
): boolean {
  const fromIntroduced =
    range.introduced === '0' || semver.gte(version, range.introduced);
  const beforeFixed =
    range.fixed === undefined || semver.lt(version, range.fixed);
  return fromIntroduced && beforeFixed;
}

/** `>=2.0.0 <2.42.0`, the node-semver form of a range. */
export function semverRange(
  range: Pick<SourceAffected, 'introduced' | 'fixed'>,
): string {
  const lower = range.introduced === '0' ? '' : `>=${range.introduced}`;
  const upper = range.fixed === undefined ? '' : `<${range.fixed}`;
  return [lower, upper].filter(Boolean).join(' ') || '*';
}

export function sortVersions(versions: string[]): string[] {
  return [...versions].sort(semver.compare);
}
