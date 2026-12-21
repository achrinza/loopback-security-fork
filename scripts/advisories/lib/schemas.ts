// SPDX-FileCopyrightText: LoopBack Contributors
// SPDX-License-Identifier: MIT

// JSON Schema checks for the source YAML, the workspace config, OSV,
// Gemnasium and CVE files. CSAF has its own validator library (see
// `checks/output.ts`).

import {readFileSync} from 'node:fs';
import path from 'node:path';
import {Ajv, type ValidateFunction} from 'ajv';
import {Ajv2020} from 'ajv/dist/2020.js';
import addFormatsModule from 'ajv-formats';
import {toolRoot} from './tool-root.ts';
import {error, type Problem} from './problems.ts';

// ajv-formats is CommonJS; its default export arrives wrapped.
const addFormats =
  addFormatsModule as unknown as typeof addFormatsModule.default;

const schemaFiles = {
  source: 'scripts/advisories/advisory.schema.json',
  workspace: 'scripts/advisories/workspace.schema.json',
  osv: 'vendors/osv-schema/validation/schema.json',
  gemnasium: 'vendors/local-gemnasium/schema.json',
  cve: 'vendors/cve-schema/schema/CVE_Record_Format.json',
};

/**
 * The CVE schema pulls in these files by `file:` references, relative to a
 * checkout of the schema repository.
 */
const cveImports = [
  'tags/adp-tags.json',
  'tags/cna-tags.json',
  'tags/reference-tags.json',
  'imports/cvss/cvss-v2.0.json',
  'imports/cvss/cvss-v3.0.json',
  'imports/cvss/cvss-v3.1.json',
  'imports/cvss/cvss-v4.0.json',
];

const ajvOptions = {strict: false, allErrors: true};

/**
 * GitLab's schema isn't written for JavaScript regular expressions. Patterns
 * like `^.+$` guard fields that hold several lines (its own advisories do),
 * so `^` and `$` must match at line breaks; and escapes like `\-` are only
 * valid without the `u` flag.
 */
function optionsFor(name: SchemaName) {
  if (name !== 'gemnasium') return ajvOptions;
  const multiline = (pattern: string, flags: string) =>
    new RegExp(pattern, flags + 'm');
  // Ajv wants a `code` name on the engine; it's only used for standalone code.
  return {
    ...ajvOptions,
    unicodeRegExp: false,
    code: {regExp: Object.assign(multiline, {code: 'multilineRegExp'})},
  };
}

export type SchemaName = keyof typeof schemaFiles;

export function checkSchema(
  name: SchemaName,
  value: unknown,
  file: string,
): Problem[] {
  const validate = compiled(name);
  if (validate(value)) return [];
  return (validate.errors ?? []).map(e =>
    error(file, e.instancePath, e.message ?? 'is invalid'),
  );
}

const cache = new Map<SchemaName, ValidateFunction>();

function compiled(name: SchemaName): ValidateFunction {
  if (!cache.has(name)) {
    const ajv =
      name === 'osv' ? new Ajv2020(ajvOptions) : new Ajv(optionsFor(name));
    addFormats(ajv);
    if (name === 'cve') addCveImports(ajv);
    cache.set(name, ajv.compile(readJson(schemaFiles[name])));
  }
  return cache.get(name)!;
}

function addCveImports(ajv: Ajv) {
  const dir = path.dirname(schemaFiles.cve);
  for (const file of cveImports) {
    // The CVSS 2.0 schema is draft-04, which Ajv doesn't ship; the CVSS
    // schemas also carry draft-04 style `id`s. Neither matters for
    // validating data, so both go.
    const schema = readJson(path.join(dir, file));
    delete schema.$schema;
    delete schema.id;
    ajv.addSchema(schema, `file:${file}`);
  }
}

function readJson(file: string) {
  return JSON.parse(readFileSync(path.join(toolRoot, file), 'utf8'));
}
