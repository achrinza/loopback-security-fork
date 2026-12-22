// SPDX-FileCopyrightText: LoopBack Contributors
// SPDX-License-Identifier: MIT

// Checks on the hand-written YAML that a JSON Schema can't express. They run
// after the schema check passes, so every field has the right shape here.

import semver from 'semver';
import {cvssVectorProblem} from '../cvss.ts';
import {parseChainIds, unknownCweIds} from '../cwe.ts';
import {advisoryFiles, relative} from '../files.ts';
import {error, warning, type Problem} from '../problems.ts';
import {matchUrlRule} from '../references.ts';
import type {Source, SourceAffected, VersionCache} from '../types.ts';
import {rangesOverlap, versionsInRange} from '../versions.ts';

export async function checkSource(
  slug: string,
  source: Source,
  cache: VersionCache,
): Promise<Problem[]> {
  const file = relative(advisoryFiles(slug).source);
  const releaseDate = source.revisions.at(-1)!.date;
  return [
    ...checkId(file, slug, source),
    ...checkRevisions(file, source),
    ...checkAliases(file, source),
    ...(await checkCwe(file, source, releaseDate)),
    ...checkCvss(file, source),
    ...source.affected.flatMap((range, i) =>
      checkRange(file, `/affected/${i}`, range, cache),
    ),
    ...checkOverlaps(file, source.affected),
    ...checkReferences(file, source),
  ];
}

function checkId(file: string, slug: string, source: Source): Problem[] {
  return source.id.toLowerCase() === slug
    ? []
    : [
        error(
          file,
          '/id',
          `must match the folder and file name (${slug.toUpperCase()})`,
        ),
      ];
}

/** Numbered 1, 2, 3… with dates that never go backwards. */
function checkRevisions(file: string, source: Source): Problem[] {
  return source.revisions.flatMap((revision, i) => {
    const previous = source.revisions[i - 1];
    const path = `/revisions/${i}`;
    if (revision.number !== i + 1)
      return [error(file, `${path}/number`, `must be ${i + 1}`)];
    if (previous && revision.date < previous.date) {
      return [
        error(
          file,
          `${path}/date`,
          'must not be earlier than the previous revision',
        ),
      ];
    }
    return [];
  });
}

function checkAliases(file: string, source: Source): Problem[] {
  const cves = (source.aliases ?? []).filter(a => a.startsWith('CVE-'));
  return cves.length > 1
    ? [error(file, '/aliases', 'can contain at most one CVE')]
    : [];
}

async function checkCwe(
  file: string,
  source: Source,
  releaseDate: string,
): Promise<Problem[]> {
  const steps = parseChainIds(source.cwe);
  const unknown = await unknownCweIds(source.cwe, releaseDate);
  const problems = unknown.map(id =>
    error(
      file,
      '/cwe',
      `${id} is not in the CWE catalogue current on ${releaseDate}`,
    ),
  );

  if (steps[0].length > 1 && !source.cwe_primary) {
    problems.push(
      error(
        file,
        '/cwe_primary',
        'is required when the chain starts with alternatives',
      ),
    );
  }
  if (source.cwe_primary && !steps.flat().includes(source.cwe_primary)) {
    problems.push(
      error(file, '/cwe_primary', 'must be one of the CWEs in `cwe`'),
    );
  }
  return problems;
}

function checkCvss(file: string, source: Source): Problem[] {
  if (source.cvss === undefined) return [];
  const problem = cvssVectorProblem(source.cvss);
  return problem ? [error(file, '/cvss', problem)] : [];
}

// ---------------------------------------------------------------------------
// Affected ranges
// ---------------------------------------------------------------------------

function checkRange(
  file: string,
  path: string,
  range: SourceAffected,
  cache: VersionCache,
): Problem[] {
  const published = cache[range.package];
  if (!published) {
    return [
      error(
        file,
        `${path}/package`,
        'not in the version cache; run `npm run advisories:resolve`',
      ),
    ];
  }

  const problems: Problem[] = [];
  const isPublished = (v: string) => v in published;

  if (range.introduced !== '0' && !isPublished(range.introduced)) {
    problems.push(
      error(
        file,
        `${path}/introduced`,
        `${range.package}@${range.introduced} was never published`,
      ),
    );
  }
  if (range.fixed !== undefined && !isPublished(range.fixed)) {
    problems.push(
      error(
        file,
        `${path}/fixed`,
        `${range.package}@${range.fixed} was never published`,
      ),
    );
  }
  if (
    range.fixed !== undefined &&
    range.introduced !== '0' &&
    !semver.gt(range.fixed, range.introduced)
  ) {
    problems.push(
      error(file, `${path}/fixed`, 'must be later than `introduced`'),
    );
  }
  if (range.last_affected !== undefined && !isPublished(range.last_affected)) {
    problems.push(
      error(
        file,
        `${path}/last_affected`,
        `${range.package}@${range.last_affected} was never published`,
      ),
    );
  }
  if (
    range.last_affected !== undefined &&
    range.introduced !== '0' &&
    semver.lt(range.last_affected, range.introduced)
  ) {
    problems.push(
      error(file, `${path}/last_affected`, 'must not be before `introduced`'),
    );
  }
  if (range.fix_commits?.length && !range.repo) {
    problems.push(
      error(file, `${path}/repo`, 'is required when `fix_commits` is given'),
    );
  }
  if (problems.length === 0 && versionsInRange(range, cache).length === 0) {
    problems.push(
      error(file, path, 'no published version falls inside this range'),
    );
  }
  return problems;
}

/** Two ranges of the same package must not claim the same version. */
function checkOverlaps(file: string, affected: SourceAffected[]): Problem[] {
  return affected.flatMap((a, i) =>
    affected.slice(i + 1).flatMap((b, offset) => {
      const overlap = a.package === b.package && rangesOverlap(a, b);
      return overlap
        ? [
            error(
              file,
              `/affected/${i + 1 + offset}`,
              `overlaps /affected/${i}`,
            ),
          ]
        : [];
    }),
  );
}

// ---------------------------------------------------------------------------
// References
// ---------------------------------------------------------------------------

function checkReferences(file: string, source: Source): Problem[] {
  const refs = source.references ?? [];
  const urls = refs.map(r => (typeof r === 'string' ? r : r.url));

  return refs.flatMap((ref, i) => {
    const path = `/references/${i}`;
    const url = urls[i];
    const role = typeof ref === 'string' ? undefined : ref.role;
    const label = typeof ref === 'string' ? undefined : ref.label;

    if (urls.indexOf(url) !== i) return [error(file, path, 'duplicate URL')];
    if (!url.startsWith('https://'))
      return [warning(file, path, 'should use https')];
    if (!matchUrlRule(url) && !role) {
      return [
        error(
          file,
          path,
          'URL not recognised; set `role` (and `label` if the role is `web`)',
        ),
      ];
    }
    if ((role ?? 'web') === 'web' && !matchUrlRule(url) && !label) {
      return [error(file, `${path}/label`, 'is required for `web` references')];
    }
    return [];
  });
}
