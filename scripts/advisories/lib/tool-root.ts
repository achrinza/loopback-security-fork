// SPDX-FileCopyrightText: LoopBack Contributors
// SPDX-License-Identifier: MIT

import {fileURLToPath} from 'node:url';

/** This repository: where the tool, its schemas and the vendored files live. */
// fileURLToPath, not URL#pathname, which gives `/C:/…` on Windows.
export const toolRoot = fileURLToPath(
  new URL('../../..', import.meta.url),
).replace(/[\\/]$/, '');
