// SPDX-FileCopyrightText: LoopBack Contributors
// SPDX-License-Identifier: MIT

// npm run advisories:ghsa -- --check-only [<slug>...]
//
// For every GHSA ID among an advisory's aliases, checks that GitHub's
// advisory states the same facts as ours: CVE, CWEs, CVSS vector, packages,
// affected versions, credits and whether it is published. It also checks
// that its title and description are the ones we'd write from our advisory
// (lib/ghsa/text.ts), printing a line diff when they aren't. Published GHSAs
// are read from GitHub's public database; drafts through `gh`, which must be
// signed in with access to the affected repository.
//
// Unlike `npm run validate`, this needs the network, so CI doesn't run it.
// Differences fail the run; an advisory that can't be seen only warns.
// Pushing our advisory to GitHub will come later; for now, only --check-only.

import {compareWithGhsa} from './lib/ghsa/compare.ts';
import {lookUpGhsa} from './lib/ghsa/lookup.ts';
import {listAdvisories} from './lib/files.ts';
import {prepareAdvisory} from './lib/pipeline.ts';
import {printProblems} from './lib/problems.ts';
import type {Advisory} from './lib/types.ts';

type Outcome = 'match' | 'differs' | 'unchecked' | 'invalid';

async function main(args: string[]): Promise<void> {
  if (!args.includes('--check-only')) {
    throw new Error(
      'Pushing to GitHub is not implemented yet. Run with --check-only.',
    );
  }
  const named = args.filter(a => !a.startsWith('--'));
  const outcomes: Outcome[] = [];
  for (const slug of named.length ? named : await listAdvisories()) {
    outcomes.push(...(await check(slug)));
  }

  const count = (o: Outcome) => outcomes.filter(x => x === o).length;
  console.log(
    `\n${count('match')} match, ${count('differs')} differ, ${count('unchecked')} couldn't be checked.`,
  );
  if (count('differs') || count('invalid')) process.exitCode = 1;
}

async function check(slug: string): Promise<Outcome[]> {
  const {advisory, problems} = await prepareAdvisory(slug);
  if (!advisory) {
    console.log(`${slug}: YAML has errors; run \`npm run validate\``);
    printProblems(problems);
    return ['invalid'];
  }
  const ids = advisory.otherAliases
    .filter(a => a.id.startsWith('GHSA-'))
    .map(a => a.id);
  if (!ids.length) return [];
  return Promise.all(ids.map(id => checkOne(advisory, id)));
}

async function checkOne(advisory: Advisory, id: string): Promise<Outcome> {
  const lookup = await lookUpGhsa(id, repositories(advisory));
  const where = `${advisory.slug} ↔ ${id}`;
  if (!lookup.found) {
    console.log(`– ${where}: can't check: ${lookup.reason}`);
    return 'unchecked';
  }
  const differences = compareWithGhsa(advisory, lookup.facts);
  if (!differences.length) {
    console.log(`✔ ${where} (${lookup.facts.source}): matches`);
    return 'match';
  }
  console.log(`✖ ${where} (${lookup.facts.source}):`);
  for (const d of differences) {
    console.log(`    ${d.field}\n      ours: ${d.ours}\n      GHSA: ${d.ghsa}`);
    if (d.diff) {
      console.log('      (- ours, + GHSA)');
      console.log(d.diff.replace(/^/gm, '      '));
    }
  }
  return 'differs';
}

/** `owner/name` of every affected GitHub repository. */
function repositories(advisory: Advisory): string[] {
  const repos = advisory.packages.flatMap(p => p.ranges.map(r => r.repo));
  return [
    ...new Set(
      repos
        .map(r => r && /^https:\/\/github\.com\/([^/]+\/[^/]+)/.exec(r)?.[1])
        .filter((r): r is string => Boolean(r)),
    ),
  ];
}

await main(process.argv.slice(2));
