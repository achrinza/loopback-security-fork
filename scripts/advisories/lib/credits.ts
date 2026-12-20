// SPDX-FileCopyrightText: LoopBack Contributors
// SPDX-License-Identifier: MIT

// Who did what, for formats that only have room for some kinds of credit.

import type {Credit, CreditType} from './types.ts';

/** People who found or reported the vulnerability. No type counts as reporting. */
export function reporters(credits: Credit[]): Credit[] {
  return credits.filter(c =>
    [undefined, 'finder', 'reporter'].includes(c.type),
  );
}

/** People who wrote the fix. */
export function fixers(credits: Credit[]): Credit[] {
  return credits.filter(c => c.type === 'remediation_developer');
}

/** What a credit type means, as a CSAF acknowledgment summary. */
export const roleSummaries: Partial<Record<CreditType, string>> = {
  analyst: 'Analysed the vulnerability',
  coordinator: 'Coordinated the disclosure',
  remediation_developer: 'Developed the fix',
  remediation_reviewer: 'Reviewed the fix',
  remediation_verifier: 'Verified the fix',
};
