// SPDX-FileCopyrightText: LoopBack Contributors
// SPDX-License-Identifier: MIT

// ESLint flat config. `@loopback/eslint-config` only supports ESLint 8's
// legacy format, so its rules are carried over here onto typescript-eslint.
// Rules that ESLint or typescript-eslint now turn on by default are left out.

import js from '@eslint/js';
import prettier from 'eslint-config-prettier';
import tseslint from 'typescript-eslint';

export default tseslint.config(
  {ignores: ['node_modules/', 'vendors/']},
  js.configs.recommended,
  ...tseslint.configs.recommended,
  {
    files: ['**/*.ts'],
    languageOptions: {
      parserOptions: {
        projectService: true,
        tsconfigRootDir: import.meta.dirname,
      },
    },
    rules: {
      // From @loopback/eslint-config
      'prefer-const': 'error',
      'no-array-constructor': 'error',
      'no-caller': 'error',
      'no-new-wrappers': 'error',
      'no-throw-literal': 'error',
      'no-unused-expressions': 'error',
      'no-var': 'error',
      'no-void': 'error',
      eqeqeq: ['error', 'smart'],
      'no-shadow': 'off',
      '@typescript-eslint/no-shadow': 'error',
      '@typescript-eslint/no-explicit-any': 'error',
      '@typescript-eslint/no-non-null-assertion': 'off',
      '@typescript-eslint/no-non-null-asserted-optional-chain': 'error',
      '@typescript-eslint/no-unused-vars': ['error', {args: 'none'}],
      '@typescript-eslint/prefer-for-of': 'error',
      '@typescript-eslint/unified-signatures': 'error',
      '@typescript-eslint/await-thenable': 'error',
      '@typescript-eslint/no-floating-promises': 'error',
      '@typescript-eslint/no-misused-promises': 'error',
      '@typescript-eslint/prefer-optional-chain': 'error',
      '@typescript-eslint/prefer-nullish-coalescing': [
        'error',
        {ignorePrimitives: {string: true, number: true, boolean: true}},
      ],
      '@typescript-eslint/return-await': 'error',
      '@typescript-eslint/naming-convention': [
        'error',
        {selector: 'default', format: ['camelCase']},
        {
          selector: 'variable',
          format: ['camelCase', 'UPPER_CASE', 'PascalCase'],
        },
        {
          selector: 'parameter',
          format: ['camelCase'],
          leadingUnderscore: 'allow',
        },
        {selector: 'typeLike', format: ['PascalCase']},
        // Differences from LoopBack's config, because this code writes other
        // people's formats: CSAF, OSV and the YAML source use snake_case keys
        // (`product_ids`, `fix_commits`), and the CSAF validator exports
        // tests named like `csaf_2_0_strict`.
        {
          selector: ['property', 'typeProperty'],
          format: ['camelCase', 'UPPER_CASE', 'PascalCase', 'snake_case'],
          leadingUnderscore: 'allow',
        },
        {
          selector: ['property', 'typeProperty'],
          modifiers: ['requiresQuotes'],
          format: null,
        },
        {selector: 'import', format: null},
      ],
    },
  },
  prettier,
);
