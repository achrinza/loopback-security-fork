// SPDX-FileCopyrightText: LoopBack Contributors
// SPDX-License-Identifier: MIT

// Every check returns a list of problems instead of throwing, so one run
// reports everything that is wrong at once.

export interface Problem {
  /** Repo-relative file the problem is in. */
  file: string;
  /** JSON pointer inside that file, e.g. `/affected/0/fixed`. */
  path: string;
  message: string;
  /** Warnings are printed but don't fail the run. */
  level: 'error' | 'warning';
}

export function error(file: string, path: string, message: string): Problem {
  return {file, path, message, level: 'error'};
}

export function warning(file: string, path: string, message: string): Problem {
  return {file, path, message, level: 'warning'};
}

export function hasErrors(problems: Problem[]): boolean {
  return problems.some(p => p.level === 'error');
}

/**
 * One line per problem. The same message repeated in one file (a warning on
 * every product version, say) is printed once with a count.
 */
export function printProblems(problems: Problem[]): void {
  for (const group of groupRepeats(problems)) {
    const [p] = group;
    const where = p.path ? `${p.file} ${p.path}` : p.file;
    const more =
      group.length > 1 ? ` (and ${group.length - 1} more like it)` : '';
    console.log(
      `  ${p.level === 'error' ? 'error  ' : 'warning'} ${where}: ${p.message}${more}`,
    );
  }
}

function groupRepeats(problems: Problem[]): Problem[][] {
  const groups = new Map<string, Problem[]>();
  for (const p of problems) {
    const key = `${p.level}|${p.file}|${p.message}`;
    groups.set(key, [...(groups.get(key) ?? []), p]);
  }
  return [...groups.values()];
}
