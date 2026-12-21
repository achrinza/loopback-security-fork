// SPDX-FileCopyrightText: LoopBack Contributors
// SPDX-License-Identifier: MIT

// Advisory IDs: LBSEC-YYYYMMDD-N, where N counts advisories first published
// on the same day. The slug (folder and file names) is the lower-case ID.

import fs from 'node:fs';
import path from 'node:path';
import {toolRoot} from './tool-root.ts';
import {workspace} from './workspace.ts';

export interface AdvisoryId {
  /** YYYY-MM-DD */
  date: string;
  sequence: number;
}

export function formatId({date, sequence}: AdvisoryId): string {
  return `LBSEC-${date.replace(/-/g, '')}-${sequence}`;
}

export function slugOf(id: AdvisoryId): string {
  return formatId(id).toLowerCase();
}

/** Same pattern as the page names on loopback.io; see `config.pagePath`. */
export function titleOf({date, sequence}: AdvisoryId): string {
  const [year, month, day] = date.split('-');
  const suffix = sequence === 1 ? '' : `-${sequence}`;
  return `LoopBack Security Advisory ${month}-${day}-${year}${suffix}`;
}

/**
 * The first free ID on a date. Both the advisories being worked on and the
 * published ones in this tool's own `advisories/` folder count as taken.
 */
export function nextFreeId(date: string): AdvisoryId {
  const taken = new Set(takenSlugs());
  let sequence = 1;
  while (taken.has(slugOf({date, sequence}))) sequence++;
  return {date, sequence};
}

function takenSlugs(): string[] {
  const dirs = new Set([
    workspace.advisoriesDir,
    path.join(toolRoot, 'advisories'),
  ]);
  return [...dirs]
    .filter(dir => fs.existsSync(dir))
    .flatMap(dir => fs.readdirSync(dir))
    .filter(name => /^lbsec-\d{8}-\d+$/.test(name));
}

/** `--date YYYY-MM-DD` from the arguments, or today (UTC). */
export function dateArgument(args: string[]): string {
  const index = args.indexOf('--date');
  const date =
    index >= 0 ? args[index + 1] : new Date().toISOString().slice(0, 10);
  if (!date || !/^\d{4}-\d{2}-\d{2}$/.test(date) || isNaN(Date.parse(date))) {
    throw new Error(`--date must be YYYY-MM-DD, not ${date}`);
  }
  return date;
}
