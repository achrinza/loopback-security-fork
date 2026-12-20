// SPDX-FileCopyrightText: LoopBack Contributors
// SPDX-License-Identifier: MIT

// JSON Schema checks for the source YAML, OSV and Gemnasium files. CSAF has
// its own validator library (see `checks/output.ts`).

import {readFileSync} from 'node:fs';
import path from 'node:path';
import {Ajv, type ValidateFunction} from 'ajv';
import {Ajv2020} from 'ajv/dist/2020.js';
import addFormatsModule from 'ajv-formats';
import {repoRoot} from './files.ts';
import {error, type Problem} from './problems.ts';

// ajv-formats is CommonJS; its default export arrives wrapped.
const addFormats =
  addFormatsModule as unknown as typeof addFormatsModule.default;

const schemaFiles = {
  source: 'scripts/advisories/advisory.schema.json',
  osv: 'vendors/osv-schema/validation/schema.json',
  gemnasium: 'vendors/local-gemnasium/schema.json',
};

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
    const schema = JSON.parse(
      readFileSync(path.join(repoRoot, schemaFiles[name]), 'utf8'),
    );
    const ajv =
      name === 'osv' ? new Ajv2020(ajvOptions) : new Ajv(optionsFor(name));
    addFormats(ajv);
    cache.set(name, ajv.compile(schema));
  }
  return cache.get(name)!;
}
