// SPDX-FileCopyrightText: LoopBack Contributors
// SPDX-License-Identifier: MIT

// What users of each affected range should do, in the same words everywhere.

import semver from 'semver';
import type {AffectedPackage, AffectedRange} from './types.ts';

/** `Upgrade to …`, `No fix is planned …` or `No fix is available yet …`. */
export function upgradeAdvice(
  pkg: AffectedPackage,
  range: AffectedRange,
): string {
  if (range.fixed) return `Upgrade to \`${pkg.name}@${range.fixed}\` or later.`;
  if (range.lastAffected) {
    const target = lowestFix(pkg);
    return (
      `No fix is planned for ${range.family}, which is no longer maintained.` +
      (target ? ` Upgrade to \`${pkg.name}@${target}\` or later.` : '')
    );
  }
  return `No fix is available yet for \`${pkg.name}\` ${range.introduced} and later.`;
}

/** The lowest fixed version of the package, to move an unmaintained line to. */
export function lowestFix(pkg: AffectedPackage): string | undefined {
  const fixes = pkg.ranges.flatMap(r => (r.fixed ? [r.fixed] : []));
  return fixes.sort(semver.compare)[0];
}
