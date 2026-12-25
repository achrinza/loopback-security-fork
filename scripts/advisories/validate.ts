// SPDX-FileCopyrightText: LoopBack Contributors
// SPDX-License-Identifier: MIT

// npm run validate
//
// For every advisory:
//   1. the YAML passes its schema and the input checks,
//   2. every generated file passes its format's official checks, including
//      the CSAF version we don't publish yet, and CVE records pass the
//      OpenJS CNA's review,
//   3. the committed files are exactly what the generator makes now,
//   4. the folder holds nothing else.
// Then prints a table of which checks passed for which advisory.
//
// With `writeOutputs: false` in `advisories.config.json` (drafts), step 3 is
// skipped and the folder should hold only the YAML and the version cache.

import fs from 'node:fs/promises';
import path from 'node:path';
import {reviewCveRecord} from './lib/checks/cna-review.ts';
import {checkOutput, checkUpToDate} from './lib/checks/output.ts';
import {advisoryFiles, listAdvisories, relative} from './lib/files.ts';
import {prepareAdvisory} from './lib/pipeline.ts';
import {error, printProblems, type Problem} from './lib/problems.ts';
import {
  renderPublished,
  renderUnpublished,
  type OutputFile,
} from './lib/render/index.ts';
import {
  columns,
  printSummary,
  type Column,
  type Results,
  type Row,
} from './lib/summary.ts';
import type {Advisory} from './lib/types.ts';
import {configFileName, workspace} from './lib/workspace.ts';

async function main(): Promise<void> {
  if (!workspace.writeOutputs) {
    console.log(
      `Drafts (writeOutputs: false in ${configFileName}): generated files are checked, not compared with committed ones.\n`,
    );
  }
  const rows: Row[] = [];
  for (const slug of await listAdvisories()) rows.push(await validate(slug));

  printSummary(rows);
  printTally(rows);
  const problems = rows.flatMap(row => Object.values(row.results).flat());
  const errors = problems.filter(p => p.level === 'error').length;
  console.log(
    `\n${rows.length} advisories, ${errors} errors, ${problems.length - errors} warnings.`,
  );
  if (errors) process.exitCode = 1;
}

/**
 * Errors and warnings per checker, and the tests that warn most, so that one
 * noisy test doesn't hide the rest:
 *   CSAF 2.1     0 errors  1002 warnings  recommendedTest_6_2_39_1 ×994, …
 */
function printTally(rows: Row[]): void {
  const lines = columns.flatMap(column => {
    const problems = rows.flatMap(row => row.results[column] ?? []);
    if (!problems.length) return [];
    const errors = problems.filter(p => p.level === 'error').length;
    const tests = new Map<string, number>();
    for (const p of problems) {
      const test = /\((\w+Test_[\d_]+)\)$/.exec(p.message)?.[1];
      if (test) tests.set(test, (tests.get(test) ?? 0) + 1);
    }
    const top = [...tests]
      .sort((a, b) => b[1] - a[1])
      .slice(0, 3)
      .map(([test, n]) => `${test} ×${n}`);
    if (tests.size > 3) top.push('…');
    return [
      [
        column.padEnd(11),
        `${errors} errors`.padStart(10),
        `${problems.length - errors} warnings`.padStart(15),
        top.join(', '),
      ]
        .join('  ')
        .trimEnd(),
    ];
  });
  if (lines.length) console.log(`\nBy checker:\n${lines.join('\n')}`);
}

async function validate(slug: string): Promise<Row> {
  const {advisory, problems: inputProblems} = await prepareAdvisory(slug);
  const results: Results = {
    Source: inputProblems,
    ...(advisory ? await checkOutputs(slug, advisory) : {}),
  };

  const problems = Object.values(results).flat();
  const failed = problems.some(p => p.level === 'error');
  console.log(`${slug}: ${failed ? 'failed' : 'ok'}`);
  printProblems(problems);
  return {slug, results};
}

async function checkOutputs(
  slug: string,
  advisory: Advisory,
): Promise<Results> {
  const published = renderPublished(advisory);
  const outputs = [...published, ...renderUnpublished(advisory)];
  const results: Results = {};
  const add = (column: Column, problems: Problem[]) => {
    results[column] = [...(results[column] ?? []), ...problems];
  };

  for (const output of outputs) {
    const column = formatColumns[output.format];
    if (column) add(column, await checkOutput(output));
    if (output.format === 'cve') add('OpenJS CNA', reviewCveRecord(output));
  }

  if (workspace.writeOutputs) {
    for (const output of published) add('Files', await checkUpToDate(output));
    add('Files', await checkNoStrayFiles(slug, published));
  } else {
    add('Files', await checkNoStrayFiles(slug, []));
  }
  return results;
}

/** The summary column for each format. Markdown has no validator. */
const formatColumns: Record<OutputFile['format'], Column | undefined> = {
  'csaf-2.0': 'CSAF 2.0',
  'csaf-2.1': 'CSAF 2.1',
  osv: 'OSV',
  gemnasium: 'Gemnasium',
  cve: 'CVE 5.2',
  markdown: undefined,
};

/** Only the YAML, the version cache and generated files belong in the folder. */
async function checkNoStrayFiles(
  slug: string,
  generated: OutputFile[],
): Promise<Problem[]> {
  const files = advisoryFiles(slug);
  const expected = new Set(
    [files.source, files.versions, ...generated.map(o => o.path)].map(f =>
      path.basename(f),
    ),
  );
  const present = await fs.readdir(files.dir);
  const hint = workspace.writeOutputs
    ? 'not generated from the YAML; remove it or add it to the YAML'
    : `drafts keep only the YAML and the version cache (writeOutputs: false in ${configFileName})`;
  return present
    .filter(name => !expected.has(name))
    .map(name => error(relative(path.join(files.dir, name)), '', hint));
}

await main();
