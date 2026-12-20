// SPDX-FileCopyrightText: LoopBack Contributors
// SPDX-License-Identifier: MIT

// Reading the hand-written YAML and the version cache next to it.

import {advisoryFiles, exists, readJson, readYaml, relative} from './files.ts';
import {error, type Problem} from './problems.ts';
import {checkSchema} from './schemas.ts';
import type {Source, VersionCache} from './types.ts';

export interface Loaded<T> {
  value?: T;
  problems: Problem[];
}

/** Parses `<slug>.yaml` and checks it against `advisory.schema.json`. */
export async function loadSource(slug: string): Promise<Loaded<Source>> {
  const file = advisoryFiles(slug).source;
  const data = await readYaml(file);
  const problems = checkSchema('source', data, relative(file));
  return problems.length ? {problems} : {value: data as Source, problems};
}

/** Reads `<slug>.versions.json`, written by `npm run advisories:resolve`. */
export async function loadVersionCache(
  slug: string,
): Promise<Loaded<VersionCache>> {
  const file = advisoryFiles(slug).versions;
  if (!(await exists(file))) {
    return {
      problems: [
        error(relative(file), '', 'missing; run `npm run advisories:resolve`'),
      ],
    };
  }
  return {value: (await readJson(file)) as VersionCache, problems: []};
}
