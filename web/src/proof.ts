// SPDX-License-Identifier: AGPL-3.0-or-later
/** Read a version 1 proof and the public key of a log (docs/ARCHITECTURE.md §5). */

import { equalBytes } from "@noble/post-quantum/utils.js";

import { InvalidProofError, UnsupportedVersionError } from "./errors.js";
import { base64, hex, integer, object, string, timestamp } from "./fields.js";
import { type Json, NotAnInteger, parseJson } from "./json.js";
import { ALG, PUBLIC_KEY_SIZE, SIGNATURE_SIZE, logId } from "./signature.js";

export const MAX_PROOF_SIZE = 256 * 1024;
export const MAX_PUBLIC_KEY_SIZE = 4 * 1024;
const MAX_PATH_LENGTH = 64;
const MAX_FILENAME_LENGTH = 255;
const MAX_ANCHOR_SIZE = 16 * 1024;
const BLOCK_HEADER_SIZE = 80;

export type AnchorType = "opentimestamps" | "rfc3161";

export interface Subject {
  readonly filename: string;
  readonly size: number;
  readonly salt: Uint8Array;
  readonly sha256: Uint8Array;
  readonly blake3: Uint8Array;
}

export interface TreeHead {
  readonly treeSize: number;
  readonly rootHash: Uint8Array;
  readonly timestamp: string;
}

/** Who signed the head: absent from an unsigned proof. */
export interface Signed {
  readonly logId: Uint8Array;
  readonly signature: Uint8Array;
}

export interface Proof {
  readonly subject: Subject;
  readonly leafIndex: number;
  readonly leafHash: Uint8Array;
  readonly inclusionPath: readonly Uint8Array[];
  readonly head: TreeHead;
  readonly signed: Signed | null;
  /** Well formed, and nothing more: this page does not check anchors. */
  readonly anchors: readonly AnchorType[];
}

export function parseProof(raw: Uint8Array): Proof {
  const document = parseJson(raw, MAX_PROOF_SIZE);
  checkVersion(document, "seal-proof");
  const fields = object(document, "proof", ["format", "version", "subject", "log"], ["anchors"]);
  const subject = readSubject(fields.get("subject"));
  const required = ["leaf_index", "leaf_hash", "inclusion_path", "tree_head"];
  const log = object(fields.get("log"), "log", required, ["log_id"]);
  const { head, signature } = readTreeHead(log.get("tree_head"));
  const identity = log.has("log_id") ? hex(log.get("log_id"), "log_id") : null;
  if ((identity === null) !== (signature === null)) {
    throw new InvalidProofError("log_id and the signature of the tree head go together");
  }
  return {
    subject,
    leafIndex: integer(log.get("leaf_index"), "leaf_index"),
    leafHash: hex(log.get("leaf_hash"), "leaf_hash"),
    inclusionPath: readPath(log.get("inclusion_path")),
    head,
    signed: identity && signature && { logId: identity, signature },
    anchors: fields.has("anchors") ? readAnchors(fields.get("anchors")) : [],
  };
}

/** Return the key of a public key file, whose log_id must be the one of that key. */
export function parsePublicKey(raw: Uint8Array): Uint8Array {
  const document = parseJson(raw, MAX_PUBLIC_KEY_SIZE);
  checkVersion(document, "seal-public-key");
  const required = ["format", "version", "alg", "public_key", "log_id"];
  const fields = object(document, "public key", required);
  checkAlgorithm(fields.get("alg"));
  const key = hex(fields.get("public_key"), "public_key", PUBLIC_KEY_SIZE);
  if (!equalBytes(hex(fields.get("log_id"), "log_id"), logId(key))) {
    throw new InvalidProofError("log_id does not match the public key");
  }
  return key;
}

/** Before any other field: the version says how to read them. */
function checkVersion(document: Json, expectedFormat: string): void {
  if (!(document instanceof Map) || document.get("format") !== expectedFormat) {
    throw new InvalidProofError(`format is not ${expectedFormat}`);
  }
  const version = document.get("version");
  if (version === NotAnInteger || (typeof version !== "number" && typeof version !== "bigint")) {
    throw new InvalidProofError("version must be an integer");
  }
  if (version !== 1) throw new UnsupportedVersionError("this version is not supported");
}

function checkAlgorithm(value: Json | undefined): void {
  if (value !== ALG) throw new InvalidProofError("unknown signature algorithm");
}

function readSubject(value: Json | undefined): Subject {
  const subject = object(value, "subject", ["filename", "size", "salt", "digests"]);
  const digests = object(subject.get("digests"), "digests", ["sha256", "blake3"]);
  return {
    filename: readFilename(subject.get("filename")),
    size: integer(subject.get("size"), "size"),
    salt: hex(subject.get("salt"), "salt"),
    sha256: hex(digests.get("sha256"), "sha256"),
    blake3: hex(digests.get("blake3"), "blake3"),
  };
}

/** A bare name, never a path. */
function readFilename(value: Json | undefined): string {
  const name = string(value, "filename");
  const length = [...name].length; // characters, where .length counts UTF-16 units
  const isPath = name === "." || name === ".." || /[/\\\0]/.test(name);
  // With the u flag, this range only matches surrogates alone: they are not Unicode text.
  if (length < 1 || length > MAX_FILENAME_LENGTH || isPath || /[\ud800-\udfff]/u.test(name)) {
    throw new InvalidProofError("filename is not a file name");
  }
  return name;
}

function readPath(value: Json | undefined): Uint8Array[] {
  if (!Array.isArray(value) || value.length > MAX_PATH_LENGTH) {
    throw new InvalidProofError(`inclusion_path must be an array of ${MAX_PATH_LENGTH} at most`);
  }
  return value.map((element) => hex(element, "inclusion_path element"));
}

function readTreeHead(value: Json | undefined): { head: TreeHead; signature: Uint8Array | null } {
  const required = ["tree_size", "root_hash", "timestamp"];
  const head = object(value, "tree_head", required, ["signature"]);
  return {
    head: {
      treeSize: integer(head.get("tree_size"), "tree_size"),
      rootHash: hex(head.get("root_hash"), "root_hash"),
      timestamp: timestamp(head.get("timestamp")),
    },
    signature: head.has("signature") ? readSignature(head.get("signature")) : null,
  };
}

function readSignature(value: Json | undefined): Uint8Array {
  const signature = object(value, "signature", ["alg", "value"]);
  checkAlgorithm(signature.get("alg"));
  return hex(signature.get("value"), "signature", SIGNATURE_SIZE);
}

function readAnchors(value: Json | undefined): AnchorType[] {
  // No anchors is written by leaving the field out: an empty array is a second spelling.
  if (!Array.isArray(value) || value.length < 1 || value.length > 2) {
    throw new InvalidProofError("anchors must be an array of one or two anchors");
  }
  const types = value.map(readAnchor);
  if (types.length === 2 && (types[0] !== "opentimestamps" || types[1] !== "rfc3161")) {
    throw new InvalidProofError("anchors must be in order, one of each type at most");
  }
  return types;
}

function readAnchor(value: Json): AnchorType {
  const type = value instanceof Map ? value.get("type") : undefined;
  if (type === "rfc3161") {
    const anchor = object(value, "anchor", ["type", "tsa", "token"]);
    if (!/^[a-z0-9.-]{1,253}$/.test(string(anchor.get("tsa"), "tsa"))) {
      throw new InvalidProofError("tsa must be a lowercase host name");
    }
    base64(anchor.get("token"), "token", MAX_ANCHOR_SIZE);
    return type;
  }
  if (type !== "opentimestamps") throw new InvalidProofError("unknown anchor type");
  const status = value instanceof Map ? value.get("status") : undefined;
  if (status !== "pending" && status !== "confirmed") {
    throw new InvalidProofError("unknown anchor status");
  }
  const header = status === "confirmed" ? ["block_header"] : [];
  const anchor = object(value, "anchor", ["type", "status", "ots", ...header]);
  base64(anchor.get("ots"), "ots", MAX_ANCHOR_SIZE);
  if (status === "confirmed") hex(anchor.get("block_header"), "block_header", BLOCK_HEADER_SIZE);
  return type;
}
