// SPDX-License-Identifier: AGPL-3.0-or-later
/** Strict readers for the fields of a document: one spelling for each value. */

import { hexToBytes } from "@noble/hashes/utils.js";

import { InvalidProofError } from "./errors.js";
import type { Json, JsonObject } from "./json.js";

const TIMESTAMP = /^([0-9]{4})-([0-9]{2})-([0-9]{2})T([0-9]{2}):([0-9]{2}):([0-9]{2})Z$/;

/** An object with all the required fields, and no field that is not known. */
export function object(
  value: Json | undefined,
  name: string,
  required: string[],
  optional: string[] = [],
): JsonObject {
  if (!(value instanceof Map)) throw new InvalidProofError(`${name} must be an object`);
  for (const key of value.keys()) {
    if (!required.includes(key) && !optional.includes(key)) {
      throw new InvalidProofError(`unknown field in ${name}`);
    }
  }
  const missing = required.filter((key) => !value.has(key));
  if (missing.length > 0) {
    throw new InvalidProofError(`missing field in ${name}: ${missing.join(", ")}`);
  }
  return value;
}

export function string(value: Json | undefined, name: string): string {
  if (typeof value !== "string") throw new InvalidProofError(`${name} must be a string`);
  return value;
}

/** From 0 to 2^53 - 1, which every JSON implementation reads exactly. */
export function integer(value: Json | undefined, name: string): number {
  if (typeof value === "bigint") throw new InvalidProofError(`${name} is out of range`);
  if (typeof value !== "number") throw new InvalidProofError(`${name} must be an integer`);
  if (value < 0) throw new InvalidProofError(`${name} is out of range`);
  return value;
}

/** Lowercase only: with both cases, a proof could change without changing its bytes. */
export function hex(value: Json | undefined, name: string, size = 32): Uint8Array {
  const text = string(value, name);
  if (text.length !== 2 * size || !/^[0-9a-f]*$/.test(text)) {
    throw new InvalidProofError(`${name} must be ${2 * size} lowercase hexadecimal digits`);
  }
  return hexToBytes(text);
}

/** Standard base64 of 1 to `limit` bytes, in the one spelling that encoding gives. */
export function base64(value: Json | undefined, name: string, limit: number): void {
  const text = string(value, name);
  const longest = 4 * Math.ceil(limit / 3);
  if (text.length > longest || !/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2,3}={1,2})?$/.test(text)) {
    throw new InvalidProofError(`${name} is not base64 of the right size`);
  }
  let decoded: string;
  try {
    decoded = atob(text);
  } catch {
    throw new InvalidProofError(`${name} is not valid base64`);
  }
  // atob ignores stray bits and missing padding: encoding again shows them.
  if (btoa(decoded) !== text) throw new InvalidProofError(`${name} is not canonical base64`);
  if (decoded.length < 1 || decoded.length > limit) {
    throw new InvalidProofError(`${name} is not base64 of the right size`);
  }
}

/** A real date and time. It is returned as written: the log signed those characters. */
export function timestamp(value: Json | undefined): string {
  const text = string(value, "timestamp");
  const parts = TIMESTAMP.exec(text);
  if (parts === null) {
    throw new InvalidProofError("timestamp must look like 2026-12-12T09:30:00Z");
  }
  const [year, month, day, hour, minute, second] = parts.slice(1).map(Number) as [
    number, number, number, number, number, number,
  ];
  const inRange = year >= 1 && month >= 1 && month <= 12 && day >= 1;
  if (!inRange || day > daysIn(year, month) || hour > 23 || minute > 59 || second > 59) {
    throw new InvalidProofError("timestamp is not a real date");
  }
  return text;
}

function daysIn(year: number, month: number): number {
  const leap = (year % 4 === 0 && year % 100 !== 0) || year % 400 === 0;
  if (month === 2) return leap ? 29 : 28;
  return [4, 6, 9, 11].includes(month) ? 30 : 31;
}
