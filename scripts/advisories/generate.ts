// SPDX-FileCopyrightText: LoopBack Contributors
// SPDX-License-Identifier: MIT

// npm run advisories:generate
//
// Writes CSAF, OSV and Gemnasium files for every advisory from its YAML.
// An advisory whose YAML has errors is skipped and its errors are printed.
// With `writeOutputs: false` in `advisories.config.json` (drafts), nothing is
// written; `npm run validate` still checks every file.

import {listAdvisories, relative, writeText} from './lib/files.ts';
import {prepareAdvisory} from './lib/pipeline.ts';
import {hasErrors, printProblems} from './lib/problems.ts';
import {renderPublished} from './lib/render/index.ts';
import {configFileName, workspace} from './lib/workspace.ts';

async function main(): Promise<void> {
  if (!workspace.writeOutputs) {
    console.log(
      `Nothing written: these are drafts (writeOutputs: false in ${configFileName}).\n` +
        'Run `npm run validate` to check them.',
    );
    return;
  }
  let failed = false;
  for (const slug of await listAdvisories()) {
    failed = !(await generate(slug)) || failed;
  }
  if (failed) process.exitCode = 1;
}

async function generate(slug: string): Promise<boolean> {
  console.log(slug);
  const {advisory, problems} = await prepareAdvisory(slug);
  printProblems(problems);
  if (!advisory || hasErrors(problems)) return false;

  for (const output of renderPublished(advisory)) {
    await writeText(output.path, output.text);
    console.log(`  wrote ${relative(output.path)}`);
  }
  return true;
}

await main();
