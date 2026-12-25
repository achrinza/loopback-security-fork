// SPDX-FileCopyrightText: LoopBack Contributors
// SPDX-License-Identifier: MIT

// Checks on the generated files: each against its format's official schema
// or test suite, plus "is the committed file what the generator makes now?".

import fs from 'node:fs/promises';
import * as csaf20Mandatory from '@secvisogram/csaf-validator-lib/mandatoryTests.js';
import * as csaf20Optional from '@secvisogram/csaf-validator-lib/optionalTests.js';
import {csaf_2_0_strict} from '@secvisogram/csaf-validator-lib/schemaTests.js';
import validateCsaf20 from '@secvisogram/csaf-validator-lib/validateStrict.js';
import * as csaf21Mandatory from '@secvisogram/csaf-validator-lib/csaf_2_1/mandatoryTests.js';
import * as csaf21Recommended from '@secvisogram/csaf-validator-lib/csaf_2_1/recommendedTests.js';
import {csaf_2_1_strict} from '@secvisogram/csaf-validator-lib/csaf_2_1/schemaTests.js';
import validateCsaf21 from '@secvisogram/csaf-validator-lib/csaf_2_1/validateStrict.js';
import {exists, relative} from '../files.ts';
import {error, warning, type Problem} from '../problems.ts';
import type {OutputFile} from '../render/index.ts';
import {checkSchema} from '../schemas.ts';

export async function checkOutput(output: OutputFile): Promise<Problem[]> {
  const file = relative(output.path);
  switch (output.format) {
    case 'csaf-2.0':
      return runCsafTests(
        file,
        output.data,
        validateCsaf20,
        [csaf_2_0_strict, ...Object.values(csaf20Mandatory)],
        Object.values(csaf20Optional),
      );
    case 'csaf-2.1':
      return runCsafTests(
        file,
        output.data,
        validateCsaf21,
        [csaf_2_1_strict, ...Object.values(csaf21Mandatory)],
        Object.values(csaf21Recommended),
      );
    case 'osv':
      return checkSchema('osv', output.data, file);
    case 'gemnasium':
      return checkSchema('gemnasium', output.data, file);
    case 'cve':
      return checkSchema('cve', withPlaceholderCveId(output.data), file);
    case 'markdown':
      // No schema; loopback.io's Jekyll build is the real check.
      return [];
  }
}

/** The committed file must be byte-for-byte what the generator makes now. */
export async function checkUpToDate(output: OutputFile): Promise<Problem[]> {
  const file = relative(output.path);
  const hint =
    'run `npm run advisories:generate`, and edit the YAML, not this file';
  if (!(await exists(output.path)))
    return [error(file, '', `missing; ${hint}`)];
  const committed = await fs.readFile(output.path, 'utf8');
  return committed === output.text
    ? []
    : [error(file, '', `out of date; ${hint}`)];
}

/**
 * A record for a CVE that isn't reserved yet has no `cveMetadata`, which the
 * schema requires; the CNA tools add it on publish. Check it as if it had one.
 */
export function withPlaceholderCveId(record: unknown): unknown {
  const r = record as {cveMetadata?: unknown};
  if (r.cveMetadata) return record;
  const placeholder = {
    cveId: 'CVE-0000-00000',
    assignerOrgId: '00000000-0000-4000-8000-000000000000',
    state: 'PUBLISHED',
  };
  return {...r, cveMetadata: placeholder};
}

// ---------------------------------------------------------------------------
// CSAF
// ---------------------------------------------------------------------------

type CsafValidate = typeof validateCsaf20 | typeof validateCsaf21;
type CsafTest = Parameters<CsafValidate>[0][number];

/**
 * Schema and mandatory tests must pass. Optional (2.0) or recommended (2.1)
 * tests only warn, as the standard intends.
 */
async function runCsafTests(
  file: string,
  doc: unknown,
  validate: CsafValidate,
  mustPass: CsafTest[],
  shouldPass: CsafTest[],
): Promise<Problem[]> {
  const {tests} = await validate([...mustPass, ...shouldPass], doc);
  return tests.flatMap(test => [
    ...(test.errors ?? []).map(e =>
      error(file, e.instancePath, `${e.message} (${test.name})`),
    ),
    ...(test.warnings ?? []).map(w =>
      warning(file, w.instancePath, `${w.message} (${test.name})`),
    ),
  ]);
}
