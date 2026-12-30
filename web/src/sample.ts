// SPDX-License-Identifier: AGPL-3.0-or-later
/** The sealed contract the page opens on, and the same with one byte changed. */

import proof from "demo-proof";

import contract from "../public/demo/contract.txt";
import key from "../public/demo/log.pub";

const SUM = "48,000";
const text = new TextDecoder().decode(contract);
const altered = contract.slice();
altered[text.indexOf(SUM) + 1] = "9".charCodeAt(0); // the text is ASCII: one byte a character

export const SAMPLE = { contract, altered, proof, key };
