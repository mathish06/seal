// SPDX-License-Identifier: AGPL-3.0-or-later
/** Strict JSON for untrusted documents.
 *
 * JSON.parse keeps the last of two equal keys, reads 1.0 and 1e0 as 1, -0 as 0, and rounds
 * large integers. Each lets two readers see different proofs in one text, so documents go
 * through this parser instead. Strings alone are left to JSON.parse, once delimited. */

import { InvalidProofError } from "./errors.js";

/** An integer that a number cannot hold exactly stays a bigint, and a number written with a
 * fraction or an exponent becomes NotAnInteger: no field accepts either. */
export type Json =
  | null
  | boolean
  | number
  | bigint
  | string
  | typeof NotAnInteger
  | Json[]
  | JsonObject;
/** A Map, so that a key such as __proto__ is a key like any other. */
export type JsonObject = Map<string, Json>;
export const NotAnInteger = Symbol("not an integer");

// Far deeper than a proof, and far from exhausting the stack.
const MAX_DEPTH = 100;
const SPACE = /[ \t\n\r]*/y;
const STRING = /"(?:[^"\\\u0000-\u001f]|\\(?:["\\/bfnrt]|u[0-9a-fA-F]{4}))*"/y;
const NUMBER = /-?(?:0|[1-9][0-9]*)(\.[0-9]+)?([eE][+-]?[0-9]+)?/y;
const WORD = /true|false|null/y;

export function parseJson(raw: Uint8Array, limit: number): Json {
  // The size is checked first: parsing a huge document is already a cost.
  if (raw.length > limit) throw new InvalidProofError("the file is too large");
  let text: string;
  try {
    // ignoreBOM keeps a byte order mark in the text, where it is then refused.
    text = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(raw);
  } catch {
    throw notJson();
  }
  return new Parser(text).document();
}

function notJson(): InvalidProofError {
  return new InvalidProofError("the file is not valid JSON");
}

class Parser {
  private position = 0;

  constructor(private readonly text: string) {}

  document(): Json {
    const value = this.value(0);
    if (this.position !== this.text.length) throw notJson();
    return value;
  }

  /** One value and the spaces around it. */
  private value(depth: number): Json {
    if (depth > MAX_DEPTH) throw notJson();
    this.match(SPACE);
    const value = this.bare(depth);
    this.match(SPACE);
    return value;
  }

  private bare(depth: number): Json {
    if (this.take("{")) return this.object(depth);
    if (this.take("[")) return this.array(depth);
    if (this.text[this.position] === '"') return this.string();
    const word = this.match(WORD);
    if (word !== null) return word[0] === "null" ? null : word[0] === "true";
    return this.number();
  }

  private object(depth: number): JsonObject {
    const result: JsonObject = new Map();
    this.match(SPACE);
    if (this.take("}")) return result;
    do {
      this.match(SPACE);
      const key = this.string();
      if (result.has(key)) throw new InvalidProofError("the file contains a duplicate key");
      this.match(SPACE);
      if (!this.take(":")) throw notJson();
      result.set(key, this.value(depth + 1));
    } while (this.take(","));
    if (!this.take("}")) throw notJson();
    return result;
  }

  private array(depth: number): Json[] {
    const result: Json[] = [];
    this.match(SPACE);
    if (this.take("]")) return result;
    do {
      result.push(this.value(depth + 1));
    } while (this.take(","));
    if (!this.take("]")) throw notJson();
    return result;
  }

  private string(): string {
    const match = this.match(STRING);
    if (match === null) throw notJson();
    return JSON.parse(match[0]) as string;
  }

  private number(): Json {
    const match = this.match(NUMBER);
    if (match === null) throw notJson();
    if (match[1] !== undefined || match[2] !== undefined) return NotAnInteger;
    if (match[0] === "-0") throw new InvalidProofError("the file contains a negative zero");
    const value = Number(match[0]);
    return Number.isSafeInteger(value) ? value : BigInt(match[0]);
  }

  private take(character: string): boolean {
    if (this.text[this.position] !== character) return false;
    this.position += 1;
    return true;
  }

  private match(pattern: RegExp): RegExpExecArray | null {
    pattern.lastIndex = this.position;
    const match = pattern.exec(this.text);
    if (match !== null) this.position = pattern.lastIndex;
    return match;
  }
}
