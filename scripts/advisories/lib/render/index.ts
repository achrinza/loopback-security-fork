// SPDX-FileCopyrightText: LoopBack Contributors
// SPDX-License-Identifier: MIT

// Every file generated for one advisory, as text ready to write or compare.

import {config} from '../../config.ts';
import {advisoryFiles, formatJson, formatYaml} from '../files.ts';
import type {Advisory} from '../types.ts';
import {renderCsaf20} from './csaf20.ts';
import {renderCsaf21} from './csaf21.ts';
import {renderCve} from './cve.ts';
import {renderGemnasium} from './gemnasium.ts';
import {renderMarkdown} from './markdown.ts';
import {renderOsv} from './osv.ts';

export interface OutputFile {
  path: string;
  /** What the file is, for messages and for picking a validator. */
  format: 'csaf-2.0' | 'csaf-2.1' | 'osv' | 'gemnasium' | 'markdown' | 'cve';
  /** The rendered object, before formatting. */
  data: unknown;
  text: string;
  /** Written and committed, rather than only checked. */
  published: boolean;
}

/** The files that are committed to the repository. */
export function renderPublished(advisory: Advisory): OutputFile[] {
  const files = advisoryFiles(advisory.slug);
  const csaf = config.publishedCsafVersion === '2.0' ? csaf20File : csaf21File;
  const outputs = [
    csaf(advisory, files.csaf),
    jsonFile(files.osv, 'osv', renderOsv(advisory)),
    markdownFile(files.markdown, renderMarkdown(advisory)),
    ...advisory.packages.map(pkg =>
      yamlFile(
        files.gemnasium(pkg.name),
        'gemnasium',
        renderGemnasium(advisory, pkg),
      ),
    ),
    ...(advisory.cna
      ? [jsonFile(files.cve, 'cve', renderCve(advisory, advisory.cna))]
      : []),
  ];
  return outputs.map(output => ({...output, published: true}));
}

/**
 * Files that are checked but not written, so CI keeps them valid too: the
 * CSAF version that isn't published, and the CVE record of advisories whose
 * CVE another CNA owns, as if the OpenJS CNA were to publish it.
 */
export function renderUnpublished(advisory: Advisory): OutputFile[] {
  const files = advisoryFiles(advisory.slug);
  const unpublished = (file: string) =>
    file.replace(/\.(\w+)\.json$/, '.unpublished.$1.json');
  const csaf = unpublished(files.csaf);
  const outputs = [
    config.publishedCsafVersion === '2.0'
      ? csaf21File(advisory, csaf)
      : csaf20File(advisory, csaf),
    ...(advisory.cna
      ? []
      : [
          jsonFile(
            unpublished(files.cve),
            'cve',
            renderCve(advisory, 'openjsf'),
          ),
        ]),
  ];
  return outputs.map(output => ({...output, published: false}));
}

/** An output before it is marked published or not. */
type Rendered = Omit<OutputFile, 'published'>;

function csaf20File(advisory: Advisory, path: string): Rendered {
  return jsonFile(path, 'csaf-2.0', renderCsaf20(advisory));
}

function csaf21File(advisory: Advisory, path: string): Rendered {
  return jsonFile(path, 'csaf-2.1', renderCsaf21(advisory));
}

function jsonFile(
  path: string,
  format: OutputFile['format'],
  data: object,
): Rendered {
  // Validators see exactly what is written, key order included.
  const clean = sortKeys(withoutUndefined(data));
  return {path, format, data: clean, text: formatJson(clean)};
}

function markdownFile(path: string, text: string): Rendered {
  return {path, format: 'markdown', data: text, text};
}

function yamlFile(
  path: string,
  format: OutputFile['format'],
  data: object,
): Rendered {
  const clean = withoutUndefined(data);
  return {path, format, data: clean, text: formatYaml(clean, yamlHeader)};
}

// REUSE-IgnoreStart
const yamlHeader =
  '# SPDX-FileCopyrightText: LoopBack Contributors\n' +
  '# SPDX-License-Identifier: MIT\n' +
  '# Generated from the advisory YAML by `npm run advisories:generate`. Do not edit.\n';
// REUSE-IgnoreEnd

/** Keys in alphabetical order at every level, so output never reorders. */
function sortKeys(value: unknown): unknown {
  if (Array.isArray(value)) return value.map(sortKeys);
  if (value === null || typeof value !== 'object') return value;
  return Object.fromEntries(
    Object.keys(value)
      .sort()
      .map(key => [key, sortKeys((value as Record<string, unknown>)[key])]),
  );
}

/** Optional fields are `undefined` in the renderers; drop them before output. */
function withoutUndefined<T>(value: T): T {
  return JSON.parse(JSON.stringify(value));
}
