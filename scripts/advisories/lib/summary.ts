// SPDX-FileCopyrightText: LoopBack Contributors
// SPDX-License-Identifier: MIT

// The table at the end of `npm run validate`: one row per advisory, one
// column per check, so it is clear at a glance which formats pass.

import type {Problem} from './problems.ts';

export const columns = [
  'Source',
  'CSAF 2.0',
  'CSAF 2.1',
  'OSV',
  'Gemnasium',
  'CVE 5.2',
  'OpenJS CNA',
  'GHSA',
  'Files',
] as const;

export type Column = (typeof columns)[number];

/** Problems found by each check. A column that is missing wasn't checked. */
export type Results = Partial<Record<Column, Problem[]>>;

export interface Row {
  slug: string;
  results: Results;
}

export function printSummary(rows: Row[]): void {
  const table = [
    ['', ...columns],
    ...rows.map(row => [row.slug, ...columns.map(c => mark(row.results[c]))]),
  ];
  const widths = table[0].map((_, i) =>
    Math.max(...table.map(cells => cells[i].length)),
  );
  console.log('');
  for (const cells of table) {
    console.log(cells.map((cell, i) => cell.padEnd(widths[i])).join('  '));
  }
  console.log(
    '\n✔ pass  ⚠ pass with warnings  ✖ fail  – not checked\n' +
      'Without `cna:` in the YAML, the CVE 5.2 and OpenJS CNA columns check the\n' +
      'record the OpenJS CNA would publish, and the review only warns.\n' +
      'GHSA needs the network, so it is checked separately:\n' +
      '`npm run advisories:ghsa -- --check-only`.',
  );
}

function mark(problems: Problem[] | undefined): string {
  if (!problems) return '–';
  if (problems.some(p => p.level === 'error')) return '✖';
  return problems.length ? '⚠' : '✔';
}
