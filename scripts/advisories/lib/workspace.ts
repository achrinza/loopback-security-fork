// SPDX-FileCopyrightText: LoopBack Contributors
// SPDX-License-Identifier: MIT

// The repository whose advisories we work on. Usually this one; a repository
// that has this tool as a submodule says where its advisories are in an
// `advisories.config.json` at its root, and runs the scripts from there.

import fs from 'node:fs';
import path from 'node:path';
import {printProblems} from './problems.ts';
import {checkSchema} from './schemas.ts';
import {toolRoot} from './tool-root.ts';

export interface Workspace {
  /** The repository the scripts were run from. */
  root: string;
  advisoriesDir: string;
  /** False for drafts: everything is checked, nothing published is written. */
  writeOutputs: boolean;
}

export const configFileName = 'advisories.config.json';

export const workspace: Workspace = loadWorkspace();

function loadWorkspace(): Workspace {
  // npm runs scripts from the package's folder; INIT_CWD is where it was run.
  const root = process.env.INIT_CWD ?? process.cwd();
  const file = path.join(root, configFileName);
  if (!fs.existsSync(file)) {
    return {
      root: toolRoot,
      advisoriesDir: path.join(toolRoot, 'advisories'),
      writeOutputs: true,
    };
  }

  const settings = JSON.parse(fs.readFileSync(file, 'utf8'));
  const problems = checkSchema('workspace', settings, configFileName);
  if (problems.length) {
    printProblems(problems);
    throw new Error(`${file} is not valid`);
  }
  return {
    root,
    advisoriesDir: path.resolve(root, settings.advisoriesDir ?? 'advisories'),
    writeOutputs: settings.writeOutputs ?? true,
  };
}
