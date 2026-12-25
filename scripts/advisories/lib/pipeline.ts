// SPDX-FileCopyrightText: LoopBack Contributors
// SPDX-License-Identifier: MIT

// The first half of both `generate` and `validate`: read an advisory's YAML
// and version cache, check them, and resolve them into an Advisory.

import {checkSource} from './checks/input.ts';
import {hasErrors, type Problem} from './problems.ts';
import {resolveAdvisory} from './resolve.ts';
import {loadSource, loadVersionCache} from './source.ts';
import type {Advisory} from './types.ts';

export interface Prepared {
  /** Missing when the input has errors. */
  advisory?: Advisory;
  problems: Problem[];
}

export async function prepareAdvisory(slug: string): Promise<Prepared> {
  const source = await loadSource(slug);
  const cache = await loadVersionCache(slug);
  const loadProblems = [...source.problems, ...cache.problems];
  if (!source.value || !cache.value) return {problems: loadProblems};

  const problems = [
    ...loadProblems,
    ...(await checkSource(slug, source.value, cache.value)),
  ];
  if (hasErrors(problems)) return {problems};

  return {advisory: await resolveAdvisory(source.value, cache.value), problems};
}
