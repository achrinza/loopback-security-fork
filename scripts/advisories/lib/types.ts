// SPDX-FileCopyrightText: LoopBack Contributors
// SPDX-License-Identifier: MIT

// The two data shapes the whole tool revolves around:
//
//   Source   – what a person writes in `advisories/<id>/<id>.yaml`.
//   Advisory – the Source with every derived value filled in (npm versions,
//              CVSS scores, CWE names, reference roles, self links).
//
// Readers (`source.ts`) produce a Source, `resolve.ts` turns it into an
// Advisory, and each renderer in `render/` turns an Advisory into one output
// format. Renderers never look anything up; everything they need is here.

// ---------------------------------------------------------------------------
// Source: hand-written YAML
// ---------------------------------------------------------------------------

export type Status = 'draft' | 'interim' | 'final';

export type Cna = 'openjsf';

export type SeverityLevel = 'low' | 'medium' | 'high' | 'critical';

export interface Source {
  id: string;
  title: string;
  status: Status;
  revisions: SourceRevision[];
  aliases?: string[];
  /** The CNA that publishes the CVE record; we then write it too. */
  cna?: Cna;
  cwe: string;
  cwe_primary?: string;
  /** Required unless `severity` is given. */
  cvss?: string;
  /** For old advisories that were only ever rated in words. */
  severity?: SeverityLevel;
  summary: string;
  description: string;
  fix?: string;
  workaround?: string;
  credits?: SourceCredit[];
  affected: SourceAffected[];
  references?: SourceReference[];
}

export interface SourceRevision {
  number: number;
  date: string;
  summary: string;
}

/** At least one of `name` and `github` is required. */
export interface SourceCredit {
  name?: string;
  affiliation?: string;
  github?: string;
  url?: string;
  type?: CreditType;
  /** Only for finders and reporters. */
  reported_via?: ReportChannel;
}

/** OSV's credit types, in lower case. */
export type CreditType =
  | 'finder'
  | 'reporter'
  | 'analyst'
  | 'coordinator'
  | 'remediation_developer'
  | 'remediation_reviewer'
  | 'remediation_verifier'
  | 'tool'
  | 'sponsor'
  | 'other';

export interface ReportChannel {
  channel: 'email' | 'github-issue' | 'github-advisory' | 'chat' | 'other';
  /** Where the report can be read, if it's public. Becomes a `report` reference. */
  url?: string;
}

export interface SourceAffected {
  package: string;
  family: string;
  repo?: string;
  introduced: string;
  fixed?: string;
  /** Instead of `fixed`, for a release line that will never be fixed. */
  last_affected?: string;
  fix_commits?: string[];
}

export type SourceReference =
  string | {url: string; role?: Role; label?: string};

// ---------------------------------------------------------------------------
// Version cache: `advisories/<id>/<id>.versions.json`
// ---------------------------------------------------------------------------

/** Package name → version → publish time (ISO 8601). */
export type VersionCache = Record<string, Record<string, string>>;

// ---------------------------------------------------------------------------
// Advisory: the resolved model every renderer reads
// ---------------------------------------------------------------------------

export interface Advisory {
  id: string;
  /** Lower-case id, used in file names and URLs. */
  slug: string;
  title: string;
  status: Status;
  /** Oldest first. */
  revisions: Revision[];
  cve?: string;
  cna?: Cna;
  otherAliases: Alias[];
  cwe: CweChain;
  cvss?: Cvss3;
  /** From the CVSS base score, or the hand-written `severity`. */
  severity: SeverityLevel;
  summary: string;
  description: string;
  fix?: string;
  workaround?: string;
  credits: Credit[];
  packages: AffectedPackage[];
  references: Reference[];
  selfLinks: SelfLinks;
}

export interface Credit {
  /** `name`, or `@github` when there's no name. */
  displayName: string;
  affiliation?: string;
  /** `displayName (affiliation)`, for formats with a single text field. */
  label: string;
  /** The person's own URL first, then their GitHub profile. */
  urls: string[];
  type?: CreditType;
  /** How they reported it, for finders and reporters. */
  reportedVia?: ReportChannel;
}

export interface Revision {
  number: number;
  /** ISO 8601 date-time, midnight UTC. */
  date: string;
  summary: string;
}

export interface Alias {
  id: string;
  /** Human name of the database that issued it, e.g. "GitHub". */
  system: string;
}

export interface Cwe {
  id: string;
  name: string;
  /** CWE catalogue version the name was taken from (CSAF 2.1 needs it). */
  version: string;
}

export interface CweChain {
  /** The chain exactly as written, e.g. `CWE-20->(CWE-125|CWE-787)`. */
  text: string;
  /** Each step of the chain; a step with several CWEs means "one of these". */
  steps: Cwe[][];
  /** The single CWE for formats that take only one: the root cause. */
  primary: Cwe;
  /** Every CWE in the chain, in order, without duplicates. */
  all: Cwe[];
}

export interface Cvss3 {
  version: '3.0' | '3.1';
  /** The full vector, including temporal metrics if given. */
  vector: string;
  /** The vector cut down to its base metrics. */
  baseVector: string;
  /** Metric abbreviation → value letter, e.g. {AV: 'N', AC: 'L'}. */
  metrics: Record<string, string>;
  baseScore: number;
  baseSeverity: Severity;
  temporalScore?: number;
  temporalSeverity?: Severity;
}

export type Severity = 'NONE' | 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';

export interface AffectedPackage {
  name: string;
  /** Package URL without a version, e.g. `pkg:npm/%40loopback/rest`. */
  purl: string;
  /** Every version ever published, oldest first. */
  publishedVersions: string[];
  ranges: AffectedRange[];
}

export interface AffectedRange {
  family: string;
  repo?: string;
  /** `0` means "every version before `fixed`". */
  introduced: string;
  fixed?: string;
  /** Instead of `fixed`: the line is no longer maintained and won't be fixed. */
  lastAffected?: string;
  /** Publish time of `fixed` on npm. */
  fixedAt?: string;
  fixCommits: string[];
  /** Every published version inside the range, oldest first. */
  affectedVersions: string[];
}

/**
 * What a link is for. The names follow OSV's reference types; each renderer
 * maps them to its own vocabulary (see `references.ts`).
 */
export type Role =
  | 'advisory'
  | 'report'
  | 'fix'
  | 'introduced'
  | 'discussion'
  | 'article'
  | 'evidence'
  | 'detection'
  | 'package'
  | 'web';

export interface Reference {
  url: string;
  role: Role;
  /** Short description for CSAF's `summary`, e.g. "GitHub Commit: LoopBack 3.x". */
  summary: string;
}

export interface SelfLinks {
  csaf: string;
  osv: string;
  /** The page on loopback.io generated from `<slug>.md`. */
  html: string;
}
