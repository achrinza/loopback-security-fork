// SPDX-FileCopyrightText: LoopBack Contributors
// SPDX-License-Identifier: MIT

// CWE chains in Red Hat's cwe-toolkit notation
// (https://github.com/RedHatProductSecurity/cwe-toolkit):
//
//   CWE-190->CWE-122              integer overflow leads to heap overflow
//   CWE-125|CWE-787               out-of-bounds read or write
//   CWE-20->(CWE-125|CWE-787)     at most one level of parentheses
//
// Names come from the CWE catalogue bundled with the CSAF validator, picking
// the catalogue that was current on the advisory's release date. That's the
// same catalogue CSAF mandatory test 6.1.11 checks against, so the names we
// write always pass.

import {cwecIndex} from '@secvisogram/csaf-validator-lib/lib/cwec.js';
import type {Cwe, CweChain} from './types.ts';

/** `CWE-20->(CWE-125|CWE-787)` → [['CWE-20'], ['CWE-125', 'CWE-787']]. */
export function parseChainIds(text: string): string[][] {
  return text.split('->').map(step => step.replace(/[()]/g, '').split('|'));
}

export async function resolveCweChain(
  text: string,
  primaryId: string | undefined,
  releaseDate: string,
): Promise<CweChain> {
  const catalogue = await catalogueAt(releaseDate);
  const lookup = (id: string): Cwe => ({
    id,
    name: catalogue.names.get(id) ?? '',
    version: catalogue.version,
  });

  const steps = parseChainIds(text).map(step => step.map(lookup));
  const all = uniqueById(steps.flat());
  const primary = primaryId ? lookup(primaryId) : steps[0][0];
  return {text, steps, primary, all};
}

/** IDs in the chain that the catalogue doesn't know. */
export async function unknownCweIds(
  text: string,
  releaseDate: string,
): Promise<string[]> {
  const catalogue = await catalogueAt(releaseDate);
  return parseChainIds(text)
    .flat()
    .filter(id => !catalogue.names.has(id));
}

interface Catalogue {
  version: string;
  names: Map<string, string>;
}

/** The newest catalogue released on or before `date` (YYYY-MM-DD). */
async function catalogueAt(date: string): Promise<Catalogue> {
  const entry =
    cwecIndex.find(e => e.date <= date) ?? cwecIndex[cwecIndex.length - 1];
  const {weaknesses} = (await entry.load()).default;
  return {
    version: entry.version,
    names: new Map(weaknesses.map(w => [w.id, w.name])),
  };
}

function uniqueById(cwes: Cwe[]): Cwe[] {
  return cwes.filter((cwe, i) => cwes.findIndex(c => c.id === cwe.id) === i);
}
