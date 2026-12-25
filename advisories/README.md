<!--
  SPDX-FileCopyrightText: LoopBack Contributors
  SPDX-License-Identifier: MIT
-->

# LoopBack Security Advisories (LBSA)

> Note: This is a work-in-progress and may be incomplete. Please see
> <https://loopback.io/doc/en/sec/index.html> for a canonical list of security
> advisories.

Each advisory is written once, as a small YAML file, and every published format
is generated from it:

| File                                 | What it is                                             | Edit it? |
| ------------------------------------ | ------------------------------------------------------ | -------- |
| `<id>/<id>.yaml`                     | The advisory, written by hand                          | Yes      |
| `<id>/<id>.versions.json`            | Every published npm version of the affected packages   | No       |
| `<id>/<id>.csaf.json`                | [CSAF 2.0][csaf20], the canonical published format     | No       |
| `<id>/<id>.osv.json`                 | [OSV 1.9.3][osv]                                       | No       |
| `<id>/<id>.<package>.gemnasium.yaml` | [GitLab Advisory Database][gemnasium], one per package | No       |
| `<id>/<id>.md`                       | The page for loopback.io/doc/en/sec/                   | No       |
| `<id>/<id>.cve.json`                 | [CVE record 5.2][cve], only with `cna: openjsf`        | No       |

The CVE record is written only when the OpenJS Foundation CNA publishes the CVE
(`cna: openjsf` in the YAML). It follows the shape of the [OpenJS CNA
tools][cna-tools], so it can be sent with `openjs-cna-experimental publish`.
Every other advisory's record is still built and checked against the CVE schema,
but not written, because GitHub owns those CVEs.

`<id>` is the lower-case advisory ID, `lbsec-YYYYMMDD-N`, where `YYYYMMDD` is
the date the advisory was first published and `N` counts advisories published on
the same day.

## Adding or changing an advisory

1. Run `npm run advisories:new` (add `-- --date YYYY-MM-DD` for another day than
   today) to start a YAML with the next free ID, and fill it in. VS Code and
   other editors with the YAML language server show the fields and their meaning
   as you type, from
   [`advisory.schema.json`](../scripts/advisories/advisory.schema.json).
2. If the affected packages changed, run `npm run advisories:resolve` to fetch
   their versions from npm.
3. Run `npm run advisories:generate`.
4. Commit the YAML and every generated file.

`npm run validate` (also run on every commit and in CI) checks the YAML, checks
each generated file with its format's official validator and each CVE record
with the [OpenJS CNA tools][cna-tools]' review, and fails if a committed file
differs from what the generator makes. To fix a generated file, change the YAML
and generate again. It ends with a table of which checks passed:

```
                  Source  CSAF 2.0  CSAF 2.1  OSV  Gemnasium  CVE 5.2  OpenJS CNA  GHSA  Files
lbsec-20180131-1  ✔       ✔         ⚠         ✔    ✔          ✔        ✔           –     ✔
```

Under the table, a line per checker gives its errors and warnings and the tests
that warn most, such as `recommendedTest_6_2_42 ×616`.

When changing a published advisory, add a revision to `revisions` instead of
editing the existing ones.

## What goes in the YAML

Only facts a person decides. Everything else is derived:

| Derived value                                                        | Where it comes from                                     |
| -------------------------------------------------------------------- | ------------------------------------------------------- |
| Publisher, TLP, distribution text, links to the published copies     | [`config.ts`](../scripts/advisories/config.ts)          |
| Affected and fixed versions, product tree, remediation dates         | `<id>.versions.json`, fetched from npm                  |
| CVSS scores and severities                                           | The `cvss` vector                                       |
| CWE names                                                            | The CWE catalogue current at the latest revision's date |
| Reference types and summaries                                        | The reference's URL, unless `role` is set               |
| Upgrade instructions ("Solution", CSAF `vendor_fix`, Gemnasium text) | `affected[].fixed`                                      |

`title` is a short, plain-text title that names the problem and the package,
such as "SQL injection through the contains filter in
loopback-connector-postgresql". It is the title of the CSAF, Gemnasium, CVE and
GHSA records and OSV's `summary`. `summary` is one sentence on what an attacker
can do; it opens the loopback.io page, the OSV details and the GHSA description.
The page's own title comes from the ID's date.

Affected versions follow node-semver's range rules: a prerelease such as
`4.0.0-alpha.3` only counts as affected when a range bound is itself a
prerelease of the same version. The OSV range is split around any such stream,
because OSV compares versions in plain semver order.

A release line that is affected but will never be fixed, such as a major that is
no longer maintained, ends with `last_affected` instead of `fixed`. Users are
told no fix is planned and pointed at the package's lowest fixed version.

Two fields accept more than their simplest form:

- **`cwe`** takes one CWE or a chain in [Red Hat's notation][cwe-chains]:
  `CWE-20->CWE-1321` means "improper input validation leads to prototype
  pollution", and `|` means "or". CSAF 2.0 can only hold one CWE, so it gets the
  first in the chain and a note with the whole chain.
- **`references`** entries can be a plain URL or `{url, role, label}`. `role`
  says what the link is (`advisory`, `report`, `fix`, `introduced`,
  `discussion`, `article`, `evidence`, `detection`, `package` or `web`) and is
  mapped to each format's own vocabulary. Links to fix commits, the npm page,
  aliases with a known page and each credit's `reported_via.url` are added
  automatically.

## Checking GitHub Security Advisories

`npm run advisories:ghsa -- --check-only [<id>...]` compares each GHSA among an
advisory's aliases with the advisory: CVE, CWEs, CVSS vector, packages, the
versions each side calls affected, credits with a GitHub account, and whether it
is published. It prints every difference as "ours" and "GHSA" and leaves the
choice of which to fix to you; some, like a CWE we chose on purpose, are
deliberate. Differences fail the run.

It also checks the GHSA's title and description against the ones we'd write: the
`title` as the title, and `summary` followed by `description`, `fix` and
`workaround` under their own headings, followed by a link to our advisory's
page. GitHub shows the packages, versions, CVSS, CWEs and credits itself, so the
description leaves them out. Whitespace doesn't count, and a description that
differs is printed as a line diff, `-` for ours and `+` for GitHub's.

Published GHSAs are read from GitHub's public database. A GHSA that isn't
published is read from the affected repository with `gh`, which needs to be
signed in as an admin or security manager of that repository; without that the
command warns that it can't check, and doesn't fail. It needs the network, so
`npm run validate` and CI don't run it. Signing in with `gh auth login` also
raises GitHub's rate limit.

Pushing an advisory to GitHub will be added later.

## Drafting in another repository

Advisories under embargo are drafted in a private repository that has this one
as a Git submodule, so the drafts use the same schema, checks and IDs. Put an
`advisories.config.json` at the private repository's root:

```json
{
  "$schema": "./security/scripts/advisories/workspace.schema.json",
  "advisoriesDir": "drafts",
  "writeOutputs": false
}
```

and run the scripts from there, e.g.
`node security/scripts/advisories/validate.ts` or npm scripts that do the same.
Then:

- `advisoriesDir` is where the advisory folders are, relative to the config.
- With `writeOutputs: false`, `advisories:generate` writes nothing and
  `npm run validate` checks every format without expecting committed copies, so
  a draft folder holds only its YAML and version cache.
- `advisories:new` treats IDs in both the drafts and this repository as taken,
  and warns when the submodule is behind GitHub.
- When the publication date is known,
  `npm run advisories:redate -- <id> [--date YYYY-MM-DD]` moves the draft to the
  first free ID on that date.

To publish, copy the draft folder into this repository's `advisories/`, set
`status: final`, generate, and delete the draft.

## CSAF 2.1

CSAF 2.1 is a Committee Specification but not yet an OASIS Standard. Every
advisory is also rendered as CSAF 2.1 and checked by `npm run validate`, but not
committed. Once 2.1 is a standard, set `publishedCsafVersion` in
[`config.ts`](../scripts/advisories/config.ts) to `'2.1'` and regenerate.

## Dependents

There are currently no known dependents on these documents. However, there are
future plans to add integration:

| Integration                                                                                           | Status  |
| ----------------------------------------------------------------------------------------------------- | ------- |
| Generation of security advisories on [loopback.io website](https://loopback.io/doc/en/sec/index.html) | Planned |
| Publishing as a CSAF Provider through csaf.data.loopback.io                                           | Planned |
| Sync with GitLab Advisory Database                                                                    | Planned |

[csaf20]: https://docs.oasis-open.org/csaf/csaf/v2.0/csaf-v2.0.html
[osv]: https://ossf.github.io/osv-schema/
[gemnasium]: https://gitlab.com/gitlab-org/security-products/gemnasium-db
[cwe-chains]: https://github.com/RedHatProductSecurity/cwe-toolkit
[cve]: https://github.com/CVEProject/cve-schema
[cna-tools]: https://github.com/UlisesGascon/openjs-cna-tools
