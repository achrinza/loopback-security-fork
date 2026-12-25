<!--
  SPDX-FileCopyrightText: LoopBack Contributors
  SPDX-License-Identifier: MIT
-->

# Scripts

This section of the Git repository contains executable scripts that are used
internally. They are TypeScript files that Node.js runs directly (Node.js 22.18
or later strips the types), so there is no build step.

## Advisories

| Command                       | Script                                                             |
| ----------------------------- | ------------------------------------------------------------------ |
| `npm run advisories:new`      | [`advisories/new-advisory.ts`](advisories/new-advisory.ts)         |
| `npm run advisories:redate`   | [`advisories/redate.ts`](advisories/redate.ts)                     |
| `npm run advisories:resolve`  | [`advisories/resolve-versions.ts`](advisories/resolve-versions.ts) |
| `npm run advisories:generate` | [`advisories/generate.ts`](advisories/generate.ts)                 |
| `npm run advisories:ghsa`     | [`advisories/ghsa.ts`](advisories/ghsa.ts)                         |
| `npm run validate`            | [`advisories/validate.ts`](advisories/validate.ts)                 |

Each entry script is short and reads top to bottom: `main()` lists the steps,
and each step is a function defined below it or in `lib/`. The data flows one
way:

```
<id>.yaml ──┐
            ├─ lib/pipeline.ts ─► Advisory ─► lib/render/*.ts ─► generated files
versions ───┘   (source.ts, checks/input.ts, resolve.ts)          │
                                                                  └─► lib/checks/output.ts
```

| File                       | What it does                                                         |
| -------------------------- | -------------------------------------------------------------------- |
| `config.ts`                | Values that are the same for every advisory                          |
| `lib/workspace.ts`         | Which repository's advisories to work on (`advisories.config.json`)  |
| `lib/ids.ts`               | Advisory IDs, and finding the next free one                          |
| `advisory.schema.json`     | JSON Schema for the hand-written YAML                                |
| `lib/types.ts`             | `Source` (the YAML) and `Advisory` (everything resolved); start here |
| `lib/source.ts`            | Reads the YAML and the version cache                                 |
| `lib/checks/input.ts`      | Checks on the YAML that a schema can't express                       |
| `lib/resolve.ts`           | `Source` → `Advisory`                                                |
| `lib/versions.ts`          | npm versions: fetching, and picking those in a range                 |
| `lib/cvss.ts`              | CVSS 3.0 and 3.1 scores from a vector                                |
| `lib/cwe.ts`               | CWE chains and names                                                 |
| `lib/references.ts`        | Reference roles and summaries                                        |
| `lib/render/*.ts`          | One renderer per output format; pure functions of an `Advisory`      |
| `lib/checks/output.ts`     | Official validators for each format, and the drift check             |
| `lib/checks/cna-review.ts` | The OpenJS CNA tools' review of CVE records                          |
| `lib/ghsa/*.ts`            | Fetching a GHSA and comparing it with our advisory                   |
| `lib/summary.ts`           | The pass/fail table printed by `npm run validate`                    |
| `lib/schemas.ts`           | JSON Schema validation with Ajv                                      |
| `lib/files.ts`             | File names and formatting                                            |
| `lib/problems.ts`          | How checks report problems                                           |
