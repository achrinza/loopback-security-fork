// SPDX-FileCopyrightText: LoopBack Contributors
// SPDX-License-Identifier: MIT

// CVSS 3.0 and 3.1 base and temporal scores, computed from the vector.
// Formulas and weights: https://www.first.org/cvss/v3.1/specification-document
// section 7, and the 3.0 specification for its simpler rounding.

import type {Cvss3, Severity} from './types.ts';

export function parseCvss(vector: string): Cvss3 {
  const [prefix, ...parts] = vector.split('/');
  const version = prefix.replace('CVSS:', '') as Cvss3['version'];
  const metrics = Object.fromEntries(parts.map(p => p.split(':')));

  const baseScore = computeBaseScore(metrics, version);
  const temporalScore = hasTemporalMetrics(metrics)
    ? computeTemporalScore(baseScore, metrics, version)
    : undefined;

  return {
    version,
    vector,
    baseVector: [
      prefix,
      ...baseMetricNames.map(m => `${m}:${metrics[m]}`),
    ].join('/'),
    metrics,
    baseScore,
    baseSeverity: severityOf(baseScore),
    temporalScore,
    temporalSeverity:
      temporalScore === undefined ? undefined : severityOf(temporalScore),
  };
}

/** Returns what's wrong with a vector, or nothing if it's usable. */
export function cvssVectorProblem(vector: string): string | undefined {
  const [prefix, ...parts] = vector.split('/');
  if (prefix !== 'CVSS:3.0' && prefix !== 'CVSS:3.1')
    return 'must start with CVSS:3.0 or CVSS:3.1';
  const metrics = Object.fromEntries(parts.map(p => p.split(':')));
  for (const name of baseMetricNames) {
    if (!(metrics[name] in weights[name]))
      return `base metric ${name} is missing or invalid`;
  }
  for (const name of temporalMetricNames) {
    if (name in metrics && !(metrics[name] in weights[name]))
      return `temporal metric ${name} is invalid`;
  }
  const known = new Set<string>([...baseMetricNames, ...temporalMetricNames]);
  const unknown = Object.keys(metrics).find(m => !known.has(m));
  return unknown ? `metric ${unknown} is not supported` : undefined;
}

// ---------------------------------------------------------------------------
// Formulas
// ---------------------------------------------------------------------------

function computeBaseScore(
  m: Record<string, string>,
  version: Cvss3['version'],
): number {
  const scopeChanged = m.S === 'C';
  const iss =
    1 - (1 - weights.C[m.C]) * (1 - weights.I[m.I]) * (1 - weights.A[m.A]);
  const impact = scopeChanged
    ? 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15
    : 6.42 * iss;
  const privileges = scopeChanged
    ? privilegesWhenScopeChanged[m.PR]
    : weights.PR[m.PR];
  const exploitability =
    8.22 * weights.AV[m.AV] * weights.AC[m.AC] * privileges * weights.UI[m.UI];

  if (impact <= 0) return 0;
  const raw = scopeChanged
    ? 1.08 * (impact + exploitability)
    : impact + exploitability;
  return roundUp(Math.min(raw, 10), version);
}

function computeTemporalScore(
  base: number,
  m: Record<string, string>,
  version: Cvss3['version'],
): number {
  const factor = (name: string) => weights[name][m[name] ?? 'X'];
  return roundUp(base * factor('E') * factor('RL') * factor('RC'), version);
}

/** CVSS "Roundup": the smallest one-decimal number not below the input. */
function roundUp(value: number, version: Cvss3['version']): number {
  if (version === '3.0') return Math.ceil(value * 10) / 10;
  // 3.1 works in integers to avoid floating-point surprises like 4.000000001.
  const scaled = Math.round(value * 100000);
  return scaled % 10000 === 0
    ? scaled / 100000
    : (Math.floor(scaled / 10000) + 1) / 10;
}

export function severityOf(score: number): Severity {
  if (score === 0) return 'NONE';
  if (score < 4) return 'LOW';
  if (score < 7) return 'MEDIUM';
  if (score < 9) return 'HIGH';
  return 'CRITICAL';
}

function hasTemporalMetrics(m: Record<string, string>): boolean {
  return temporalMetricNames.some(name => name in m);
}

// ---------------------------------------------------------------------------
// Weights
// ---------------------------------------------------------------------------

export const baseMetricNames = [
  'AV',
  'AC',
  'PR',
  'UI',
  'S',
  'C',
  'I',
  'A',
] as const;
export const temporalMetricNames = ['E', 'RL', 'RC'] as const;

const impactWeights = {H: 0.56, L: 0.22, N: 0};
const notDefined = {X: 1};

const weights: Record<string, Record<string, number>> = {
  AV: {N: 0.85, A: 0.62, L: 0.55, P: 0.2},
  AC: {L: 0.77, H: 0.44},
  PR: {N: 0.85, L: 0.62, H: 0.27},
  UI: {N: 0.85, R: 0.62},
  S: {U: 1, C: 1},
  C: impactWeights,
  I: impactWeights,
  A: impactWeights,
  E: {...notDefined, H: 1, F: 0.97, P: 0.94, U: 0.91},
  RL: {...notDefined, U: 1, W: 0.97, T: 0.96, O: 0.95},
  RC: {...notDefined, C: 1, R: 0.96, U: 0.92},
};

const privilegesWhenScopeChanged: Record<string, number> = {
  N: 0.85,
  L: 0.68,
  H: 0.5,
};
