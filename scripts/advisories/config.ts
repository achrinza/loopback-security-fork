// SPDX-FileCopyrightText: LoopBack Contributors
// SPDX-License-Identifier: MIT

// Values that are the same for every advisory. Changing one here changes
// every generated file on the next `npm run advisories:generate`.

export const config = {
  /**
   * Which CSAF version is written to `<id>.csaf.json`. The other version is
   * still rendered and validated by `npm run validate`, so switching is a
   * one-line change once CSAF 2.1 is an OASIS Standard.
   */
  publishedCsafVersion: '2.0' as '2.0' | '2.1',

  osvSchemaVersion: '1.9.3',

  publisher: {
    category: 'vendor',
    name: 'LoopBack',
    namespace: 'https://loopback.io',
  },

  // REUSE-IgnoreStart
  distributionText:
    'Disclosure is not limited.\n' +
    'SPDX-FileCopyrightText: LoopBack Contributors\n' +
    'SPDX-License-Identifier: MIT',
  // REUSE-IgnoreEnd

  language: 'en',

  /** Root of the CSAF product tree; every package sits under it. */
  productTreeRoot: {vendor: 'LoopBack', family: 'LoopBack'},

  /**
   * CPE vendor part, as in `cpe:2.3:a:<vendor>:<product>:<version>:...`.
   * NVD files OpenJS Foundation projects (express, eslint) under `openjsf`.
   */
  cpeVendor: 'openjsf',

  /**
   * CVE Numbering Authorities we write CVE records for. An advisory opts in
   * with `cna:`; the record follows the OpenJS CNA tools' shape
   * (https://github.com/UlisesGascon/openjs-cna-tools).
   */
  cnas: {
    openjsf: {orgId: 'ce714d77-add3-4f53-aff5-83d477b104bb'},
  },

  /**
   * Where the published CSAF and OSV copies live: one folder per year of
   * first publication, as a CSAF provider's directory must be (CSAF 2.0
   * requirement 11), and OSV follows suit. CSAF also requires the file name
   * to be the lower-case tracking ID plus `.json` (section 5.1).
   * lbsec-20220806-1 → …/csaf/2022/lbsec-20220806-1.json.
   */
  dataLink(format: 'csaf' | 'osv', slug: string): string {
    const extension = {csaf: 'json', osv: 'osv.json'}[format];
    const year = /^lbsec-(\d{4})/.exec(slug)![1];
    return `https://security.loopback.io/en/advisories/${format}/${year}/${slug}.${extension}`;
  },

  /**
   * The advisory's page on loopback.io, keeping the existing naming:
   * LBSEC-20190617-1 → /doc/en/sec/Security-advisory-06-17-2019.html.
   * A second advisory on the same day gets a `-2` suffix.
   */
  pagePath(id: string): string {
    const [, year, month, day, sequence] =
      /^LBSEC-(\d{4})(\d{2})(\d{2})-(\d+)$/.exec(id)!;
    const suffix = sequence === '1' ? '' : `-${sequence}`;
    return `/doc/en/sec/Security-advisory-${month}-${day}-${year}${suffix}.html`;
  },

  pageHost: 'https://loopback.io',

  npmRegistry: 'https://registry.npmjs.org',
};
