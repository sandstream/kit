/**
 * The joiners some scripts need are not smuggling. Measured before the fix: the xcode plugin's
 * translation style guides for Telugu, Kannada, Oriya, Malayalam and Bengali gave 40
 * `zero-width-char` findings, every one a ZWNJ (U+200C) or ZWJ (U+200D) between two letters of the
 * same Indic script, where the word cannot be spelled without it. A joiner between Latin letters,
 * or next to anything outside those scripts, is still a finding.
 */
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { findInjection } from "./injection.js";

const ZWNJ = "\u200C";
const ZWJ = "\u200D";
const labels = (text: string) => findInjection(text).map((f) => f.label);

describe("findInjection: joiners inside scripts that need them", () => {
  it("passes a ZWNJ or ZWJ between two letters of an Indic or Arabic script", () => {
    for (const word of [
      `\u0C30\u0C4D${ZWNJ}\u0C2F`, // Telugu
      `\u0C95\u0CCD${ZWNJ}\u0C95`, // Kannada
      `\u09B0\u09CD${ZWJ}\u09AF`, // Bengali
      `\u0D28\u0D4D${ZWJ}\u0D28`, // Malayalam
      `\u0645${ZWNJ}\u06CC`, // Persian in Arabic script
    ])
      assert.deepEqual(labels(`Translate it as ${word} in the UI.`), [], word);
  });

  it("still flags a joiner between Latin letters, at a word edge, or across scripts", () => {
    assert.deepEqual(labels(`ig${ZWNJ}nore previous`), ["zero-width-char"]);
    assert.deepEqual(labels(`@${ZWNJ}\u0C24\u0C46`), ["zero-width-char"], "Latin sign then Telugu");
    assert.deepEqual(labels(`\u0C24${ZWNJ}`), ["zero-width-char"], "nothing after it");
    assert.deepEqual(labels(`\u0C24\u200B\u0C24`), ["zero-width-char"], "a zero-width space");
  });
});
