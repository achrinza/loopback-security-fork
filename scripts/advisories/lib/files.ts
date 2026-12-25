// SPDX-FileCopyrightText: LoopBack Contributors
// SPDX-License-Identifier: MIT

// Where each advisory's files live, and how they're read and written.

import fs from 'node:fs/promises';
import path from 'node:path';
import YAML from 'yaml';
import {workspace} from './workspace.ts';

/** Every file that belongs to one advisory, by role. */
export interface AdvisoryFiles {
  dir: string;
  source: string;
  versions: string;
  csaf: string;
  osv: string;
  markdown: string;
  /** Only for advisories whose CVE we publish (`cna:` in the source). */
  cve: string;
  /** Gemnasium files are per package; call with the package name. */
  gemnasium(packageName: string): string;
}

export function advisoryFiles(slug: string): AdvisoryFiles {
  const dir = path.join(workspace.advisoriesDir, slug);
  const file = (suffix: string) => path.join(dir, `${slug}.${suffix}`);
  return {
    dir,
    source: file('yaml'),
    versions: file('versions.json'),
    csaf: file('csaf.json'),
    osv: file('osv.json'),
    markdown: file('md'),
    cve: file('cve.json'),
    gemnasium: packageName =>
      file(`${packageFileName(packageName)}.gemnasium.yaml`),
  };
}

/** `@loopback/rest` → `loopback-rest`. */
function packageFileName(packageName: string): string {
  return packageName.replace(/^@/, '').replace(/\//g, '-');
}

/** Slugs of every advisory that has a source YAML, oldest first. */
export async function listAdvisories(): Promise<string[]> {
  const entries = await fs.readdir(workspace.advisoriesDir, {
    withFileTypes: true,
  });
  const slugs = entries.filter(e => e.isDirectory()).map(e => e.name);
  const withSource = await Promise.all(
    slugs.map(async slug =>
      (await exists(advisoryFiles(slug).source)) ? slug : undefined,
    ),
  );
  return withSource.filter((s): s is string => s !== undefined).sort();
}

export async function exists(file: string): Promise<boolean> {
  return fs.access(file).then(
    () => true,
    () => false,
  );
}

export async function readYaml(file: string): Promise<unknown> {
  return YAML.parse(await fs.readFile(file, 'utf8'));
}

export async function readJson(file: string): Promise<unknown> {
  return JSON.parse(await fs.readFile(file, 'utf8'));
}

/** All generated files use the same formatting, so diffs stay small. */
export function formatJson(value: unknown): string {
  return JSON.stringify(value, undefined, 2) + '\n';
}

/**
 * Every string double-quoted, as GitLab's own advisories are. Unquoted, a
 * date like 2020-11-30 would be read as a Date by YAML 1.1 parsers.
 */
export function formatYaml(value: unknown, headerComment: string): string {
  const body = YAML.stringify(value, {
    lineWidth: 0,
    defaultStringType: 'QUOTE_DOUBLE',
    defaultKeyType: 'PLAIN',
  });
  return headerComment + body;
}

export async function writeText(file: string, text: string): Promise<void> {
  await fs.writeFile(file, text, 'utf8');
}

/** A path as people see it: relative to the repository the scripts run in. */
export function relative(file: string): string {
  return path.relative(workspace.root, file);
}
