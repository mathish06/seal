// SPDX-License-Identifier: AGPL-3.0-or-later
/** Which of the files dropped together is the proof, the key, or the file to check. */

export const ROLES = ["file", "proof", "key"] as const;
export type Role = (typeof ROLES)[number];
export type Chosen<T> = Partial<Record<Role, T>>;

function roleOf(name: string): Role {
  if (/\.seal\.json$/i.test(name)) return "proof";
  return /\.pub$/i.test(name) ? "key" : "file";
}

/** Null when two files have the same role: guessing would leave one of them unchecked. */
export function sortFiles<T extends { readonly name: string }>(files: readonly T[]): Chosen<T> | null {
  const chosen: Chosen<T> = {};
  for (const file of files) {
    const role = roleOf(file.name);
    if (chosen[role] !== undefined) return null;
    chosen[role] = file;
  }
  return chosen;
}
