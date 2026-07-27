// SPDX-License-Identifier: Apache-2.0

/**
 * RFC 8785 — JSON Canonicalization Scheme (JCS).
 *
 * The leaf hash is SHA-256 over these bytes, so this file decides whether two
 * parties agree on what a leaf *is*. `JSON.stringify` with sorted keys is not
 * a substitute: it sorts by UTF-16 code unit rather than by code point, and it
 * serialises numbers by a rule that is close to, but not, ECMAScript's
 * `Number::toString` as RFC 8785 requires. Both differences are invisible
 * until a non-BMP key or a large integer appears, at which point two honest
 * implementations compute different roots and the log looks tampered with.
 */

/**
 * Characters with a mandatory two-character escape (RFC 8785 §3.2.2.2).
 * Everything else below 0x20 uses the \u00xx form; nothing above it is
 * escaped, so the output is UTF-8 with the source's own characters intact.
 */
const SHORT_ESCAPES = new Map([
  [0x08, "\\b"],
  [0x09, "\\t"],
  [0x0a, "\\n"],
  [0x0c, "\\f"],
  [0x0d, "\\r"],
  [0x22, '\\"'],
  [0x5c, "\\\\"]
]);

/**
 * Serialise a string per RFC 8785 §3.2.2.2.
 *
 * @param {string} value
 * @returns {string}
 */
function serialiseString(value) {
  let out = '"';
  for (const character of value) {
    const code = /** @type {number} */ (character.codePointAt(0));
    const short = SHORT_ESCAPES.get(code);
    if (short !== undefined) {
      out += short;
    } else if (code < 0x20) {
      out += `\\u${code.toString(16).padStart(4, "0")}`;
    } else {
      out += character;
    }
  }
  return `${out}"`;
}

/**
 * Serialise a number per RFC 8785 §3.2.2.3, which defers to ECMAScript
 * `Number::toString` with the exception that `-0` serialises as `0`.
 *
 * V8's `Number.prototype.toString` already implements the shortest
 * round-tripping representation the RFC requires, so the work here is the
 * exponent formatting, which differs: ECMAScript writes `1e+21`, and that is
 * what the RFC's own test vectors expect.
 *
 * @param {number} value
 * @returns {string}
 */
function serialiseNumber(value) {
  if (!Number.isFinite(value)) {
    throw new TypeError("NaN and Infinity have no JSON serialisation");
  }
  if (value === 0) return "0"; // also normalises -0
  return String(value);
}

/**
 * Sort object keys by code point, as RFC 8785 §3.2.3 requires.
 *
 * `Array.prototype.sort` on strings compares UTF-16 code units, which orders a
 * non-BMP key before some BMP keys and is the single most likely way for two
 * implementations to disagree. Comparing arrays of code points avoids it.
 *
 * @param {string} a
 * @param {string} b
 * @returns {number}
 */
function compareCodePoints(a, b) {
  const left = Array.from(a, (character) => /** @type {number} */ (character.codePointAt(0)));
  const right = Array.from(b, (character) => /** @type {number} */ (character.codePointAt(0)));
  const shared = Math.min(left.length, right.length);
  for (let index = 0; index < shared; index += 1) {
    if (left[index] !== right[index]) return left[index] - right[index];
  }
  return left.length - right.length;
}

/**
 * @param {unknown} value
 * @param {Set<object>} seen
 * @returns {string}
 */
function serialise(value, seen) {
  if (value === null) return "null";
  if (value === true) return "true";
  if (value === false) return "false";

  const type = typeof value;
  if (type === "number") return serialiseNumber(/** @type {number} */ (value));
  if (type === "string") return serialiseString(/** @type {string} */ (value));

  if (type !== "object") {
    // undefined, function, symbol, bigint. JSON has no representation for any
    // of them, and silently dropping one would change the hashed bytes.
    throw new TypeError(`${type} has no JSON serialisation`);
  }

  const object = /** @type {object} */ (value);
  if (seen.has(object)) throw new TypeError("circular structure");
  seen.add(object);

  try {
    if (Array.isArray(object)) {
      const items = object.map((item) => serialise(item, seen));
      return `[${items.join(",")}]`;
    }

    // Own enumerable string keys only, matching JSON.stringify's view of an
    // object. Symbol keys and inherited properties are not JSON data.
    const keys = Object.keys(object).sort(compareCodePoints);
    const members = keys.map(
      (key) => `${serialiseString(key)}:${serialise(/** @type {any} */ (object)[key], seen)}`
    );
    return `{${members.join(",")}}`;
  } finally {
    seen.delete(object);
  }
}

/**
 * Canonicalize a JSON value to the RFC 8785 form.
 *
 * Throws on input that has no canonical JSON form — `undefined`, functions,
 * symbols, bigints, NaN, Infinity, and circular structures. This is one of the
 * two places in the package that throws, and deliberately: it is a builder,
 * not a verifier. A caller handing it unserialisable input has a bug, and
 * returning a verdict would let that bug reach the log as a leaf whose bytes
 * nobody can reproduce. The verifiers, which take hostile input, never throw.
 *
 * @param {unknown} value
 * @returns {string} Canonical JSON. Encode as UTF-8 before hashing.
 */
export function canonicalize(value) {
  return serialise(value, new Set());
}
