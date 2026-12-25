// SPDX-FileCopyrightText: LoopBack Contributors
// SPDX-License-Identifier: MIT

export default {
  extends: ['@commitlint/config-conventional'],
  rules: {
    'header-max-length': [2, 'always', 100],
    'body-leading-blank': [2, 'always'],
    'footer-leading-blank': [0, 'always'],
  },
};
