// SPDX-License-Identifier: Apache-2.0

import assert from "node:assert/strict";
import test from "node:test";
import { canonicalize } from "../src/canonicalize.js";

/**
 * RFC 8785 test vectors.
 *
 * Every control character in this file is written as an escape sequence rather
 * than as a literal byte, so what is being asserted survives copy-paste, diff
 * tools and editors that normalise whitespace.
 */

test("object keys sort by code point, not by UTF-16 code unit", () => {
  const input = {
    "\u20ac": "Euro Sign",
    "\r": "Carriage Return",
    "\ufb33": "Hebrew Letter Dalet With Dagesh",
    1: "One",
    "\u{1f600}": "Emoji: Grinning Face",
    "\u0080": "Control",
    "\u00f6": "Latin Small Letter O With Diaeresis"
  };

  assert.equal(
    canonicalize(input),
    '{"\\r":"Carriage Return",' +
      '"1":"One",' +
      '"\u0080":"Control",' +
      '"\u00f6":"Latin Small Letter O With Diaeresis",' +
      '"\u20ac":"Euro Sign",' +
      '"\ufb33":"Hebrew Letter Dalet With Dagesh",' +
      '"\u{1f600}":"Emoji: Grinning Face"}'
  );
});

test("the non-BMP key sorts last, which a UTF-16 code-unit sort gets wrong", () => {
  // U+1F600 is a surrogate pair in UTF-16 beginning \uD83D, and
  // 0xD83D < 0xFB33 — so the default sort puts the emoji first while the code
  // point order puts it last. This one case is the whole difference between
  // "JSON.stringify with sorted keys" and RFC 8785.
  assert.deepEqual(["\u{1f600}", "\ufb33"].sort(), ["\u{1f600}", "\ufb33"]);

  assert.equal(canonicalize({ "\u{1f600}": 1, "\ufb33": 2 }), '{"\ufb33":2,"\u{1f600}":1}');
});

test("strings escape exactly the characters RFC 8785 requires", () => {
  assert.equal(canonicalize("\b\t\n\f\r\"\\"), '"\\b\\t\\n\\f\\r\\"\\\\"');
  assert.equal(canonicalize("\u0000"), '"\\u0000"');
  assert.equal(canonicalize("\u001f"), '"\\u001f"');

  // 0x7F and the C1 range are >= 0x20, so they are emitted literally.
  assert.equal(canonicalize("\u007f"), '"\u007f"');
  assert.equal(canonicalize("\u0080"), '"\u0080"');

  // Forward slash is never escaped.
  assert.equal(canonicalize("/"), '"/"');
});

test("numbers serialise per ECMAScript Number::toString", () => {
  /** @type {[number, string][]} */
  const cases = [
    [0, "0"],
    [-0, "0"],
    [1, "1"],
    [-1, "-1"],
    [1.5, "1.5"],
    [4.5, "4.5"],
    [0.002, "0.002"],
    [1e20, "100000000000000000000"],
    [1e21, "1e+21"],
    [1e30, "1e+30"],
    [1e-6, "0.000001"],
    [1e-7, "1e-7"],
    [1e-27, "1e-27"],
    [333333333.33333329, "333333333.3333333"],
    [9007199254740992, "9007199254740992"],
    [5e-324, "5e-324"],
    [1.7976931348623157e308, "1.7976931348623157e+308"]
  ];

  for (const [value, expected] of cases) {
    assert.equal(canonicalize(value), expected, `${value} serialised incorrectly`);
  }
});

test("the RFC 8785 worked example canonicalises exactly", () => {
  // The RFC writes the string as "\u20ac$\u000F\u000aA'\u0042\u0022\u005c\\\"\/",
  // which decodes to: euro, $, U+000F, newline, A, ', B, ", backslash,
  // backslash, ", forward slash.
  const input = {
    numbers: [333333333.33333329, 1e30, 4.5, 2e-3, 0.000000000000000000000000001],
    string: "\u20ac$\u000f\nA'B\"\\\\\"/",
    literals: [null, true, false]
  };

  const expectedString =
    '"' + "\u20ac$" + "\\u000f" + "\\n" + "A'B" + '\\"' + "\\\\" + "\\\\" + '\\"' + "/" + '"';

  assert.equal(
    canonicalize(input),
    '{"literals":[null,true,false],' +
      '"numbers":[333333333.3333333,1e+30,4.5,0.002,1e-27],' +
      `"string":${expectedString}}`
  );
});

test("arrays keep their order and nesting is canonicalised throughout", () => {
  assert.equal(canonicalize([3, 1, 2]), "[3,1,2]");
  assert.equal(
    canonicalize({ b: { d: 1, c: 2 }, a: [{ f: 1, e: 2 }] }),
    '{"a":[{"e":2,"f":1}],"b":{"c":2,"d":1}}'
  );
  assert.equal(canonicalize([]), "[]");
  assert.equal(canonicalize({}), "{}");
});

test("literals and the empty string", () => {
  assert.equal(canonicalize(null), "null");
  assert.equal(canonicalize(true), "true");
  assert.equal(canonicalize(false), "false");
  assert.equal(canonicalize(""), '""');
});

test("values with no canonical JSON form are refused rather than silently dropped", () => {
  // canonicalize is a builder, not a verifier: a leaf whose bytes nobody can
  // reproduce must never be constructed in the first place.
  assert.throws(() => canonicalize(undefined), TypeError);
  assert.throws(() => canonicalize(() => {}), TypeError);
  assert.throws(() => canonicalize(Symbol("x")), TypeError);
  assert.throws(() => canonicalize(1n), TypeError);
  assert.throws(() => canonicalize(Number.NaN), TypeError);
  assert.throws(() => canonicalize(Number.POSITIVE_INFINITY), TypeError);
  assert.throws(() => canonicalize({ a: undefined }), TypeError);

  const circular = /** @type {Record<string, unknown>} */ ({});
  circular.self = circular;
  assert.throws(() => canonicalize(circular), TypeError);
});

test("a repeated sibling reference is not mistaken for a cycle", () => {
  const shared = { a: 1 };
  assert.equal(canonicalize({ x: shared, y: shared }), '{"x":{"a":1},"y":{"a":1}}');
});
