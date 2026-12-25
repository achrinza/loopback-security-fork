// SPDX-FileCopyrightText: LoopBack Contributors
// SPDX-License-Identifier: MIT

// The OpenJS CNA's own editorial review of a CVE record: the rules its tools
// apply before publishing (a remediation credit, metrics, version ranges on
// one major, description length and so on).

import {reviewRecord} from '@ulisesgascon/openjs-cna-tools/review';
import {relative} from '../files.ts';
import {error, warning, type Problem} from '../problems.ts';
import type {OutputFile} from '../render/index.ts';
import {withPlaceholderCveId} from './output.ts';

/**
 * For a record we publish, anything the reviewer raises is an error, as it
 * would block `openjs-cna-experimental publish`. For a record we only check,
 * it is a warning.
 */
export function reviewCveRecord(output: OutputFile): Problem[] {
  const file = relative(output.path);
  const report = output.published ? error : warning;
  const {issues} = reviewRecord(withPlaceholderCveId(output.data), {
    strict: true,
  });
  return (
    issues
      // Our pinned copy of the CVE schema already checks this.
      .filter(issue => issue.rule !== 'mitre-schema')
      .map(issue =>
        report(
          file,
          issue.path,
          `${issue.message} (OpenJS CNA review: ${issue.rule})`,
        ),
      )
  );
}
