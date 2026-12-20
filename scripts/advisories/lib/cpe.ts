// SPDX-FileCopyrightText: LoopBack Contributors
// SPDX-License-Identifier: MIT

// CPE 2.3 names for npm packages, the way NVD writes them.

import {config} from '../config.ts';

/**
 * `@loopback/rest` 9.0.0 →
 * `cpe:2.3:a:openjsf:\@loopback\/rest:9.0.0:*:*:*:*:node.js:*:*`.
 *
 * The product is the npm package name as is, with the characters CPE
 * reserves escaped, and the target software is `node.js`. Pass `*` as the
 * version for a name that matches every version, as CVE ranges use.
 */
export function cpeName(packageName: string, version: string): string {
  const product = escapeCpe(packageName);
  const ver = version === '*' ? '*' : escapeCpe(version);
  return `cpe:2.3:a:${config.cpeVendor}:${product}:${ver}:*:*:*:*:node.js:*:*`;
}

/** CPE 2.3 formatted strings allow letters, digits, `_`, `-` and `.` unescaped. */
function escapeCpe(value: string): string {
  return value.replace(/[^A-Za-z0-9_.-]/g, c => `\\${c}`);
}
