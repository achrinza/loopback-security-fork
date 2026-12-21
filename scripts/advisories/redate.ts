// SPDX-FileCopyrightText: LoopBack Contributors
// SPDX-License-Identifier: MIT

// npm run advisories:redate -- <slug> [--date YYYY-MM-DD]
//
// Moves a draft advisory to the first free ID on a new date (today by
// default), usually its actual publication date: renames its folder and
// files, and updates `id`, `title` and the date of its first revision.

import fs from 'node:fs/promises';
import path from 'node:path';
import YAML from 'yaml';
import {advisoryFiles, exists, relative, writeText} from './lib/files.ts';
import {
  dateArgument,
  formatId,
  nextFreeId,
  slugOf,
  titleOf,
} from './lib/ids.ts';

async function main(args: string[]): Promise<void> {
  const [oldSlug] = args.filter(a => !a.startsWith('--'));
  const date = dateArgument(args);
  const oldFiles = advisoryFiles(oldSlug ?? '');
  if (!oldSlug || !(await exists(oldFiles.source))) {
    throw new Error(
      `usage: npm run advisories:redate -- <slug> [--date YYYY-MM-DD]`,
    );
  }

  const doc = YAML.parseDocument(await fs.readFile(oldFiles.source, 'utf8'));
  if (doc.get('status') !== 'draft') {
    throw new Error(`${oldSlug} is not a draft; a published ID never changes`);
  }

  if (oldSlug.startsWith(`lbsec-${date.replace(/-/g, '')}-`)) {
    console.log(`${oldSlug} is already dated ${date}`);
    return;
  }

  const id = nextFreeId(date);
  doc.set('id', formatId(id));
  doc.set('title', titleOf(id));
  doc.setIn(['revisions', 0, 'date'], date);
  await writeText(oldFiles.source, doc.toString({lineWidth: 0}));

  const newFiles = await renameAll(oldSlug, slugOf(id));
  console.log(`${oldSlug} → ${slugOf(id)}: ${relative(newFiles.dir)}`);
}

/** The folder, and every file in it named after the old slug. */
async function renameAll(oldSlug: string, newSlug: string) {
  const oldDir = advisoryFiles(oldSlug).dir;
  const newFiles = advisoryFiles(newSlug);
  await fs.rename(oldDir, newFiles.dir);
  for (const name of await fs.readdir(newFiles.dir)) {
    if (!name.startsWith(`${oldSlug}.`)) continue;
    await fs.rename(
      path.join(newFiles.dir, name),
      path.join(newFiles.dir, newSlug + name.slice(oldSlug.length)),
    );
  }
  return newFiles;
}

await main(process.argv.slice(2));
