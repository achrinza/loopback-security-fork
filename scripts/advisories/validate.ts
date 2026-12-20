// SPDX-FileCopyrightText: LoopBack Contributors
// SPDX-License-Identifier: MIT

// npm run validate
//
// For every advisory:
//   1. the YAML passes its schema and the input checks,
//   2. every generated file passes its format's official checks, including
//      the CSAF version we don't publish yet,
//   3. the committed files are exactly what the generator makes now,
//   4. the folder holds nothing else.

import fs from 'node:fs/promises';
import path from 'node:path';
import {checkOutput, checkUpToDate} from './lib/checks/output.ts';
import {advisoryFiles, listAdvisories, relative} from './lib/files.ts';
import {prepareAdvisory} from './lib/pipeline.ts';
import {error, hasErrors, printProblems, type Problem} from './lib/problems.ts';
import {
  renderPublished,
  renderUnpublished,
  type OutputFile,
} from './lib/render/index.ts';
import type {Advisory} from './lib/types.ts';

async function main(): Promise<void> {
  const slugs = await listAdvisories();
  const problems: Problem[] = [];
  for (const slug of slugs) problems.push(...(await validate(slug)));
  const errors = problems.filter(p => p.level === 'error').length;
  console.log(
    `\n${slugs.length} advisories, ${errors} errors, ${problems.length - errors} warnings.`,
  );
  if (hasErrors(problems)) process.exitCode = 1;
}

async function validate(slug: string): Promise<Problem[]> {
  const {advisory, problems: inputProblems} = await prepareAdvisory(slug);
  const problems = advisory
    ? [...inputProblems, ...(await checkOutputs(slug, advisory))]
    : inputProblems;

  console.log(`${slug}: ${hasErrors(problems) ? 'failed' : 'ok'}`);
  printProblems(problems);
  return problems;
}

async function checkOutputs(
  slug: string,
  advisory: Advisory,
): Promise<Problem[]> {
  const published = renderPublished(advisory);
  const unpublished = renderUnpublished(advisory);
  const checks = await Promise.all([
    ...[...published, ...unpublished].map(checkOutput),
    ...published.map(checkUpToDate),
    checkNoStrayFiles(slug, published),
  ]);
  return checks.flat();
}

/** Only the YAML, the version cache and generated files belong in the folder. */
async function checkNoStrayFiles(
  slug: string,
  published: OutputFile[],
): Promise<Problem[]> {
  const files = advisoryFiles(slug);
  const expected = new Set(
    [files.source, files.versions, ...published.map(o => o.path)].map(f =>
      path.basename(f),
    ),
  );
  const present = await fs.readdir(files.dir);
  return present
    .filter(name => !expected.has(name))
    .map(name =>
      error(
        relative(path.join(files.dir, name)),
        '',
        'not generated from the YAML; remove it or add it to the YAML',
      ),
    );
}

await main();
