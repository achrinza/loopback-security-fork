// SPDX-FileCopyrightText: LoopBack Contributors
// SPDX-License-Identifier: MIT

/** This repository: where the tool, its schemas and the vendored files live. */
export const toolRoot = new URL('../../..', import.meta.url).pathname.replace(
  /\/$/,
  '',
);
