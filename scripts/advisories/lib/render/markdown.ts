// SPDX-FileCopyrightText: LoopBack Contributors
// SPDX-License-Identifier: MIT

// Advisory → the Markdown page loopback.io publishes under /doc/en/sec/,
// keeping the layout of the existing hand-written pages.

import {config} from '../../config.ts';
import {fixers, reporters} from '../credits.ts';
import type {
  Advisory,
  AffectedPackage,
  AffectedRange,
  Credit,
  ReportChannel,
} from '../types.ts';
import {channelName} from '../references.ts';
import {upgradeAdvice} from '../upgrades.ts';

export function renderMarkdown(advisory: Advisory): string {
  const sections = [
    frontMatter(advisory),
    keyFacts(advisory),
    section('Description', advisory.description),
    advisory.fix && section('The Fix', advisory.fix),
    advisory.workaround && section('Workaround', advisory.workaround),
    reporters(advisory.credits).length > 0 &&
      section('Reported by', reportedBy(advisory)),
    fixers(advisory.credits).length > 0 &&
      section('Fixed by', fixedBy(advisory)),
    section('Versions affected', versionsAffected(advisory)),
    section('Solution', solution(advisory)),
    section('References', references(advisory)),
  ];
  return sections.filter(Boolean).join('\n\n') + '\n';
}

function section(heading: string, body: string): string {
  return `### ${heading}\n\n${body}`;
}

function frontMatter(advisory: Advisory): string {
  const pageDate = config
    .pagePath(advisory.id)
    .match(/Security-advisory-(.+)\.html$/)![1];
  return [
    '---',
    `title: 'Security advisory ${pageDate}'`,
    'lang: en',
    'layout: page',
    'toc: false',
    'keywords: LoopBack',
    'tags: security',
    'sidebar: security_sidebar',
    `permalink: ${config.pagePath(advisory.id)}`,
    '---',
  ].join('\n');
}

/** `- **Security risk**: Medium (CVSS: 5.3), CVE-2020-4988` and the summary. */
function keyFacts(advisory: Advisory): string {
  const level = advisory.severity;
  const severity = level.charAt(0).toUpperCase() + level.slice(1);
  const score = advisory.cvss
    ? ` (CVSS: ${advisory.cvss.baseScore.toFixed(1)})`
    : '';
  const cve = advisory.cve
    ? `, [${advisory.cve}](https://www.cve.org/CVERecord?id=${advisory.cve})`
    : '';
  return [
    `- **Security risk**: ${severity}${score}${cve}`,
    `- **Vulnerability**: ${advisory.summary}`,
  ].join('\n');
}

// ---------------------------------------------------------------------------
// Reported by
// ---------------------------------------------------------------------------

/** `[@gabjauf](https://github.com/gabjauf) via [GitHub issue](…)`, or a list. */
function reportedBy(advisory: Advisory): string {
  const people = reporters(advisory.credits).map(
    credit =>
      creditLink(credit) +
      (credit.reportedVia ? ` via ${reportChannel(credit.reportedVia)}` : ''),
  );
  return people.length === 1
    ? `${people[0]}.`
    : people.map(p => `- ${p}`).join('\n');
}

/** The people who wrote the fix, one per line when there are several. */
function fixedBy(advisory: Advisory): string {
  const people = fixers(advisory.credits).map(creditLink);
  return people.length === 1
    ? `${people[0]}.`
    : people.map(p => `- ${p}`).join('\n');
}

function creditLink(credit: Credit): string {
  const name = credit.urls[0]
    ? `[${credit.displayName}](${credit.urls[0]})`
    : credit.displayName;
  return credit.affiliation ? `${name} (${credit.affiliation})` : name;
}

function reportChannel(report: ReportChannel): string {
  return report.url
    ? `[${channelName(report)}](${report.url})`
    : channelName(report);
}

// ---------------------------------------------------------------------------
// Versions and solution
// ---------------------------------------------------------------------------

/** `` `loopback` 2.0.0 to 2.41.2, `loopback` 3.0.0 to 3.25.1. `` */
function versionsAffected(advisory: Advisory): string {
  const phrases = advisory.packages.flatMap(pkg =>
    pkg.ranges.map(range => affectedPhrase(pkg, range)),
  );
  return `${phrases.join(', ')}.`;
}

function affectedPhrase(pkg: AffectedPackage, range: AffectedRange): string {
  const first = range.affectedVersions[0];
  const last = range.affectedVersions.at(-1)!;
  if (range.lastAffected)
    return `\`${pkg.name}\` ${first} to ${last} (no fix planned)`;
  if (range.fixed === undefined)
    return `\`${pkg.name}\` ${first} and later (no fix yet)`;
  if (range.introduced === '0') return `\`${pkg.name}\` ${last} and below`;
  return `\`${pkg.name}\` ${first} to ${last}`;
}

/** Upgrade instructions per range, with the `package.json` line to use. */
function solution(advisory: Advisory): string {
  const ranges = advisory.packages.flatMap(pkg =>
    pkg.ranges.map(range => ({pkg, range})),
  );
  const fixed = ranges.filter(({range}) => range.fixed);
  if (fixed.length === 0)
    return 'No fix is available yet. See the workaround above, if there is one.';

  const blocks = fixed.map(({pkg, range}) => {
    const lead =
      fixed.length > 1 ? `For ${range.family} users: upgrade` : 'Upgrade';
    return [
      `${lead} to \`${pkg.name}\` ${range.fixed} or later. Make sure your application's \`package.json\` has:`,
      '```json\n"dependencies": {\n  ...\n' +
        `  "${pkg.name}": "^${range.fixed}",\n` +
        '  ...\n},\n```',
    ].join('\n\n');
  });
  const unmaintained = ranges
    .filter(({range}) => range.lastAffected)
    .map(
      ({pkg, range}) =>
        `For ${range.family} users: ${upgradeAdvice(pkg, range)}`,
    );
  blocks.unshift(...unmaintained);
  const update =
    'Then update your project dependencies:\n\n```sh\ncd <app-root>\nnpm update\n```';
  return [...blocks, update].join('\n\n');
}

// ---------------------------------------------------------------------------
// References
// ---------------------------------------------------------------------------

function references(advisory: Advisory): string {
  const machineReadable = [
    `[CSAF version](${advisory.selfLinks.csaf})`,
    `[OSV version](${advisory.selfLinks.osv})`,
  ];
  const links = advisory.references.map(r => `[${r.summary}](${r.url})`);
  return [...machineReadable, ...links].map(l => `- ${l}`).join('\n');
}
