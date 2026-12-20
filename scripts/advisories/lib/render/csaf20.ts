// SPDX-FileCopyrightText: LoopBack Contributors
// SPDX-License-Identifier: MIT

// Advisory → CSAF 2.0 (https://docs.oasis-open.org/csaf/csaf/v2.0/csaf-v2.0.html)

import {config} from '../../config.ts';
import type {Advisory} from '../types.ts';
import * as common from './csaf-common.ts';

export function renderCsaf20(advisory: Advisory) {
  return {
    document: {
      category: 'csaf_security_advisory',
      csaf_version: '2.0',
      title: advisory.title,
      aggregate_severity: common.aggregateSeverity(advisory),
      publisher: common.publisher(),
      tracking: common.tracking(advisory),
      distribution: {text: config.distributionText, tlp: {label: 'WHITE'}},
      lang: config.language,
      acknowledgments: common.acknowledgments(advisory),
      references: common.documentReferences(advisory),
    },
    product_tree: common.productTree(advisory, (cpe, purl) => ({cpe, purl})),
    vulnerabilities: [
      {
        cve: advisory.cve,
        ids: common.vulnerabilityIds(advisory),
        // CSAF 2.0 has room for one CWE; the full chain is in a note.
        cwe: {id: advisory.cwe.primary.id, name: advisory.cwe.primary.name},
        notes: common.vulnerabilityNotes(advisory),
        product_status: common.productStatus(advisory),
        remediations: common.remediations(advisory),
        scores: advisory.cvss && [
          {
            products: common.allAffectedProductIds(advisory),
            cvss_v3: common.cvssV3Object(advisory.cvss),
          },
        ],
        references: common.vulnerabilityReferences(advisory),
      },
    ],
  };
}
