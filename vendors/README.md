<!--
  SPDX-FileCopyrightText: LoopBack Contributors
  SPDX-License-Identifier: MIT
-->

# Vendors

This directory contains directories (usually Git submodules) that this Git
repository depends on. If the directory is prefixed with `local-`, it is not a
Git submodule.

| Directory          | Used by                                                     | Git Submodule? |
| ------------------ | ----------------------------------------------------------- | -------------- |
| `local-gemnasium/` | [Gemnasium validation](../scripts/advisories/lib/schemas.ts) | No             |
| `osv-schema/`      | [OSV validation](../scripts/advisories/lib/schemas.ts), pinned to v1.9.3 | Yes |
| `cve-schema/`      | [CVE record validation](../scripts/advisories/lib/schemas.ts), pinned to v5.2.0 | Yes |

CSAF validation uses the
[`@secvisogram/csaf-validator-lib`](https://github.com/secvisogram/csaf-validator-lib)
npm package.
