// SPDX-FileCopyrightText: LoopBack Contributors
// SPDX-License-Identifier: MIT

// npm run advisories:new [-- --date YYYY-MM-DD]
//
// Starts a draft advisory: picks the first free LBSEC ID on the date (today
// by default) and writes a YAML to fill in. The date is only a guess at the
// publication date; `npm run advisories:redate` moves the draft later.

import {execFileSync} from 'node:child_process';
import fs from 'node:fs/promises';
import path from 'node:path';
import {advisoryFiles, relative, writeText} from './lib/files.ts';
import {dateArgument, formatId, nextFreeId, slugOf} from './lib/ids.ts';
import type {AdvisoryId} from './lib/ids.ts';
import {toolRoot} from './lib/tool-root.ts';
import {workspace} from './lib/workspace.ts';

async function main(args: string[]): Promise<void> {
  warnIfToolIsBehind();
  const id = nextFreeId(dateArgument(args));
  const files = advisoryFiles(slugOf(id));
  await fs.mkdir(files.dir, {recursive: true});
  await writeText(files.source, draftYaml(id, files.dir));
  console.log(`${formatId(id)}: wrote ${relative(files.source)}`);
  console.log(
    'Fill it in, then run `npm run advisories:resolve` and `npm run validate`.',
  );
}

/**
 * IDs already published in loopbackio/security only count as taken if this
 * copy of it has them. When the tool is a submodule of another repository,
 * check that it is up to date with GitHub.
 */
function warnIfToolIsBehind(): void {
  if (workspace.root === toolRoot) return;
  const git = (...args: string[]) =>
    execFileSync('git', ['-C', toolRoot, ...args], {
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'ignore'],
      timeout: 15_000,
    }).trim();
  let latest: string;
  try {
    latest = git('ls-remote', 'origin', 'HEAD').split(/\s/)[0];
  } catch {
    console.warn(
      `warning: could not reach GitHub to check that ${relative(toolRoot)} is up to date; the ID may already be taken.`,
    );
    return;
  }
  try {
    git('merge-base', '--is-ancestor', latest, 'HEAD');
  } catch {
    console.warn(
      `warning: ${relative(toolRoot)} is behind GitHub, so recently published IDs may look free. ` +
        `Run \`git submodule update --remote ${relative(toolRoot)}\` first.`,
    );
  }
}

function draftYaml(id: AdvisoryId, dir: string): string {
  const schema = path.relative(
    dir,
    path.join(toolRoot, 'scripts/advisories/advisory.schema.json'),
  );
  // Every TODO fails `npm run validate` until it is filled in.
  return `# SPDX-FileCopyrightText: LoopBack Contributors
# SPDX-License-Identifier: MIT
# yaml-language-server: $schema=${schema}

id: ${formatId(id)}
title: 'TODO: short title, e.g. SQL injection through the contains filter in loopback-connector-postgresql'
status: draft
revisions:
  - number: 1
    date: ${id.date}
    summary: Initial release.

# Uncomment when the OpenJS Foundation CNA assigns the CVE.
# cna: openjsf
# aliases:
#   - CVE-YYYY-NNNNN
#   - GHSA-xxxx-xxxx-xxxx
cwe: TODO, e.g. CWE-89
cvss: TODO, e.g. CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H

summary: >-
  TODO: one sentence on what an attacker can do.
description: |
  TODO: who is affected and how.
fix: |
  TODO: what the fix changed.
# workaround: |
#   What users who can't upgrade can do.

credits:
  - name: TODO
    github: TODO
    type: finder
    reported_via:
      channel: email # or github-issue, github-advisory, chat, other
      # url: link to the report, if public
  - github: TODO
    type: remediation_developer

affected:
  - package: TODO
    family: TODO, e.g. LoopBack 4
    repo: https://github.com/loopbackio/TODO
    introduced: 0.0.0
    # fixed: x.y.z
    # fix_commits:
    #   - <full commit SHA>

references: []
`;
}

await main(process.argv.slice(2));
