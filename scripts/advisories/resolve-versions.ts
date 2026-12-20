// SPDX-FileCopyrightText: LoopBack Contributors
// SPDX-License-Identifier: MIT

// npm run advisories:resolve [-- <slug>...]
//
// Fetches every published version of each affected package from the npm
// registry and writes it to `<slug>.versions.json`. Run it when adding an
// advisory or changing its packages; generating and validating then work
// offline and always give the same result.

import {
  advisoryFiles,
  formatJson,
  listAdvisories,
  relative,
  writeText,
} from './lib/files.ts';
import {printProblems} from './lib/problems.ts';
import {loadSource} from './lib/source.ts';
import {fetchVersionCache} from './lib/versions.ts';

async function main(slugs: string[]): Promise<void> {
  for (const slug of slugs.length ? slugs : await listAdvisories()) {
    await resolve(slug);
  }
}

async function resolve(slug: string): Promise<void> {
  console.log(slug);
  const source = await loadSource(slug);
  if (!source.value) {
    printProblems(source.problems);
    process.exitCode = 1;
    return;
  }

  const cache = await fetchVersionCache(
    source.value.affected.map(a => a.package),
  );
  const file = advisoryFiles(slug).versions;
  await writeText(file, formatJson(cache));
  console.log(`  wrote ${relative(file)}`);
}

await main(process.argv.slice(2));
