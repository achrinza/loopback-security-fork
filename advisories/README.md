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

1. Copy an existing `<id>.yaml` into a new folder and edit it. VS Code and other
   editors with the YAML language server show the fields and their meaning as
   you type, from
   [`advisory.schema.json`](../scripts/advisories/advisory.schema.json).
2. If the affected packages changed, run `npm run advisories:resolve` to fetch
   their versions from npm.
3. Run `npm run advisories:generate`.
4. Commit the YAML and every generated file.

`npm run validate` (also run on every commit and in CI) checks the YAML, checks
each generated file with its format's official validator, and fails if a
committed file differs from what the generator makes. To fix a generated file,
change the YAML and generate again.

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

Affected versions follow node-semver's range rules: a prerelease such as
`4.0.0-alpha.3` only counts as affected when a range bound is itself a
prerelease of the same version. The OSV range is split around any such stream,
because OSV compares versions in plain semver order.

Two fields accept more than their simplest form:

- **`cwe`** takes one CWE or a chain in [Red Hat's notation][cwe-chains]:
  `CWE-20->CWE-1321` means "improper input validation leads to prototype
  pollution", and `|` means "or". CSAF 2.0 can only hold one CWE, so it gets the
  first in the chain and a note with the whole chain.
- **`references`** entries can be a plain URL or `{url, role, label}`. `role`
  says what the link is (`advisory`, `report`, `fix`, `introduced`,
  `discussion`, `article`, `evidence`, `detection`, `package` or `web`) and is
  mapped to each format's own vocabulary. Links to fix commits, the npm page,
  aliases with a known page and `reported_via.url` are added automatically.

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
