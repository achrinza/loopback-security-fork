// SPDX-FileCopyrightText: LoopBack Contributors
// SPDX-License-Identifier: MIT

// Types for the part of the OpenJS CNA tools we use. The package ships none.

declare module '@ulisesgascon/openjs-cna-tools/review' {
  export interface ReviewIssue {
    /** Rule id, e.g. `metrics-present`, or `mitre-schema`. */
    rule: string;
    tier: string;
    severity: 'blocker' | 'warning' | 'suggestion';
    path: string;
    message: string;
  }

  export interface Review {
    summary: {
      rating: 'ready' | 'needs-work' | 'blocked';
      blockers: number;
      warnings: number;
      suggestions: number;
      total: number;
    };
    issues: ReviewIssue[];
  }

  /** `strict` (the default) turns every warning into a blocker. */
  export function reviewRecord(
    record: unknown,
    options?: {strict?: boolean},
  ): Review;
}
