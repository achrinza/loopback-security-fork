// SPDX-FileCopyrightText: LoopBack Contributors
// SPDX-License-Identifier: MIT

// The title and description a GHSA should have, written from our advisory's
// `title`, description, fix and workaround, and a line diff for when GitHub's
// differ. The description holds our prose
// only: GitHub shows the packages, versions, CVSS, CWEs and credits itself.

import type {Advisory} from '../types.ts';

export interface GhsaText {
  summary: string;
  description: string;
}

export function renderGhsaText(advisory: Advisory): GhsaText {
  const sections = [
    advisory.summary.trim(),
    section('Description', advisory.description),
    advisory.fix && section('The Fix', advisory.fix),
    advisory.workaround && section('Workaround', advisory.workaround),
    `See [${advisory.id}](${advisory.selfLinks.html}) for how to upgrade.`,
  ];
  return {
    summary: advisory.title,
    description: sections.filter(Boolean).join('\n\n'),
  };
}

function section(heading: string, body: string): string {
  return `### ${heading}\n\n${body.trim()}`;
}

/**
 * Text as GitHub keeps it can differ from ours in ways that don't show:
 * CRLF line ends, trailing spaces, extra blank lines.
 */
export function normalizeText(text: string | undefined): string {
  return (text ?? '')
    .replace(/\r\n?/g, '\n')
    .replace(/[ \t]+$/gm, '')
    .replace(/\n{3,}/g, '\n\n')
    .trim();
}

/**
 * `-` lines only ours has and `+` lines only GitHub's has, with up to two
 * unchanged lines around each change. A plain LCS: descriptions are short.
 */
export function lineDiff(ours: string, theirs: string): string {
  const a = ours.split('\n');
  const b = theirs.split('\n');
  const lcs = Array.from({length: a.length + 1}, () =>
    new Array<number>(b.length + 1).fill(0),
  );
  for (let i = a.length - 1; i >= 0; i--) {
    for (let j = b.length - 1; j >= 0; j--) {
      lcs[i][j] =
        a[i] === b[j]
          ? lcs[i + 1][j + 1] + 1
          : Math.max(lcs[i + 1][j], lcs[i][j + 1]);
    }
  }
  const lines: {mark: ' ' | '-' | '+'; text: string}[] = [];
  let i = 0;
  let j = 0;
  while (i < a.length || j < b.length) {
    if (i < a.length && j < b.length && a[i] === b[j]) {
      lines.push({mark: ' ', text: a[i++]});
      j++;
    } else if (
      j >= b.length ||
      (i < a.length && lcs[i + 1][j] >= lcs[i][j + 1])
    ) {
      lines.push({mark: '-', text: a[i++]});
    } else {
      lines.push({mark: '+', text: b[j++]});
    }
  }
  const near = (k: number) =>
    lines.slice(Math.max(0, k - 2), k + 3).some(line => line.mark !== ' ');
  const shown: string[] = [];
  lines.forEach((line, k) => {
    if (near(k)) shown.push(`${line.mark} ${line.text}`.trimEnd());
    else if (shown.at(-1) !== '  …') shown.push('  …');
  });
  return shown.join('\n');
}
