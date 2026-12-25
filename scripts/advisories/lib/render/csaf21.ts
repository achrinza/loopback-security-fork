// SPDX-FileCopyrightText: LoopBack Contributors
// SPDX-License-Identifier: MIT

// Advisory → CSAF 2.1 (https://docs.oasis-open.org/csaf/csaf/v2.1/csaf-v2.1.html)
//
// Differences from 2.0 that matter here:
//   - `$schema` is required.
//   - TLP 2.0 labels: WHITE became CLEAR.
//   - `cwes` is a list, and each entry names its catalogue version.
//   - `scores` became `metrics`, with the CVSS object under `content`.
//   - `license_expression` says how the document is licensed.
//   - Product identification uses a `purls` list instead of one `purl`.
//   - The title should not repeat the tracking ID (recommended test 6.2.22).

import {config} from '../../config.ts';
import type {Advisory} from '../types.ts';
import * as common from './csaf-common.ts';

export function renderCsaf21(advisory: Advisory) {
  return {
    $schema: 'https://docs.oasis-open.org/csaf/csaf/v2.1/schema/csaf.json',
    document: {
      category: 'csaf_security_advisory',
      csaf_version: '2.1',
      title: advisory.title,
      aggregate_severity: common.aggregateSeverity(advisory),
      publisher: common.publisher(),
      tracking: common.tracking(advisory),
      distribution: {text: config.distributionText, tlp: {label: 'CLEAR'}},
      license_expression: 'MIT',
      lang: config.language,
      acknowledgments: common.acknowledgments(advisory),
      references: common.documentReferences(advisory),
    },
    product_tree: common.productTree(
      advisory,
      (cpe, purl) => ({cpe, purls: [purl]}),
      {platform: 'Node.js'},
    ),
    vulnerabilities: [
      {
        cve: advisory.cve,
        ids: common.vulnerabilityIds(advisory),
        cwes: advisory.cwe.all,
        notes: common.vulnerabilityNotes(advisory),
        product_status: common.productStatus(advisory),
        remediations: common.remediations(advisory),
        metrics: advisory.cvss && [
          {
            products: common.allAffectedProductIds(advisory),
            content: {cvss_v3: common.cvssV3Object(advisory.cvss)},
          },
        ],
        references: common.vulnerabilityReferences(advisory),
      },
    ],
  };
}
