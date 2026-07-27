// SPDX-License-Identifier: Apache-2.0

import assert from "node:assert/strict";
import test from "node:test";
import { sha256Prefixed } from "../src/hash.js";
import { inclusionProof, merkleRoot, verifyConsistency, verifyInclusion } from "../src/merkle.js";

/**
 * The verifiers run on a sceptic's machine, against bytes BNA handed them.
 * Their contract — return a verdict, never throw — therefore has to survive
 * input chosen by someone trying to break them, not merely input that is
 * accidentally wrong. A verifier that throws on hostile input is a verifier
 * whose caller can be made to crash instead of getting `false`.
 */

const NOT_A_HASH = [
  null,
  undefined,
  0,
  1,
  -1,
  Number.NaN,
  Number.POSITIVE_INFINITY,
  "",
  "sha256:0000",
  {},
  [],
  { length: 32 },
  new Uint8Array(0),
  new Uint8Array(31),
  new Uint8Array(33),
  new Uint8Array(64),
  new Uint16Array(32),
  new ArrayBuffer(32),
  Symbol("hash"),
  () => {},
  true,
  false
];

const NOT_AN_INDEX = [
  null,
  undefined,
  -1,
  1.5,
  Number.NaN,
  Number.POSITIVE_INFINITY,
  Number.MAX_SAFE_INTEGER + 1,
  "0",
  "1e9",
  {},
  [],
  -0.0001,
  2 ** 53
];

/** @returns {Promise<Uint8Array[]>} */
function leaves(count) {
  return Promise.all(
    Array.from({ length: count }, (_unused, index) =>
      sha256Prefixed(0x00, [new TextEncoder().encode(`leaf-${index}`)])
    )
  );
}

test("verifyInclusion returns false for every non-hash in the hash position", async () => {
  const set = await leaves(8);
  const root = await merkleRoot(set);
  const proof = await inclusionProof(3, set);

  for (const value of NOT_A_HASH) {
    assert.equal(
      await verifyInclusion(/** @type {any} */ (value), 3, 8, proof, root),
      false,
      `accepted ${String(value?.constructor?.name ?? typeof value)} as a leaf hash`
    );
    assert.equal(
      await verifyInclusion(set[3], 3, 8, proof, /** @type {any} */ (value)),
      false,
      `accepted ${String(value?.constructor?.name ?? typeof value)} as a root`
    );
  }
});

test("verifyInclusion returns false for every non-index in the index and size positions", async () => {
  const set = await leaves(8);
  const root = await merkleRoot(set);
  const proof = await inclusionProof(3, set);

  for (const value of NOT_AN_INDEX) {
    assert.equal(await verifyInclusion(set[3], /** @type {any} */ (value), 8, proof, root), false);
    assert.equal(await verifyInclusion(set[3], 3, /** @type {any} */ (value), proof, root), false);
  }
});

test("verifyInclusion returns false for malformed proof arrays", async () => {
  const set = await leaves(8);
  const root = await merkleRoot(set);
  const proof = await inclusionProof(3, set);

  const malformed = [
    null,
    undefined,
    "proof",
    {},
    42,
    [...proof, new Uint8Array(31)], // a truncated hash among valid ones
    [...proof, null],
    [...proof, "sha256:aaaa"],
    proof.slice(0, 1), // too short
    [...proof, ...proof], // too long
    []
  ];

  for (const value of malformed) {
    assert.equal(
      await verifyInclusion(set[3], 3, 8, /** @type {any} */ (value), root),
      false,
      `accepted a malformed proof: ${JSON.stringify(value?.length ?? value)}`
    );
  }
});

test("verifyInclusion returns false when the index is outside the tree", async () => {
  const set = await leaves(8);
  const root = await merkleRoot(set);
  const proof = await inclusionProof(3, set);

  assert.equal(await verifyInclusion(set[3], 8, 8, proof, root), false);
  assert.equal(await verifyInclusion(set[3], 9, 8, proof, root), false);
  assert.equal(await verifyInclusion(set[3], 3, 0, proof, root), false);
  assert.equal(await verifyInclusion(set[3], 2 ** 40, 2 ** 41, proof, root), false);
});

test("verifyConsistency returns false for hostile sizes and roots", async () => {
  const set = await leaves(16);
  const oldRoot = await merkleRoot(set.slice(0, 5));
  const newRoot = await merkleRoot(set);

  for (const value of NOT_AN_INDEX) {
    assert.equal(
      await verifyConsistency(/** @type {any} */ (value), oldRoot, 16, newRoot, []),
      false
    );
    assert.equal(
      await verifyConsistency(5, oldRoot, /** @type {any} */ (value), newRoot, []),
      false
    );
  }

  for (const value of NOT_A_HASH) {
    assert.equal(
      await verifyConsistency(5, /** @type {any} */ (value), 16, newRoot, []),
      false
    );
    assert.equal(await verifyConsistency(5, oldRoot, 16, /** @type {any} */ (value), []), false);
  }

  // A tree cannot shrink, and size 0 proves nothing.
  assert.equal(await verifyConsistency(16, newRoot, 5, oldRoot, []), false);
  assert.equal(await verifyConsistency(0, oldRoot, 16, newRoot, []), false);
});

test("a tree is consistent with itself only on an empty proof and equal roots", async () => {
  const set = await leaves(9);
  const root = await merkleRoot(set);
  const other = await merkleRoot(set.slice(0, 8));

  assert.equal(await verifyConsistency(9, root, 9, root, []), true);
  assert.equal(await verifyConsistency(9, root, 9, other, []), false);
  assert.equal(await verifyConsistency(9, root, 9, root, [root]), false);
});

test("prototype-polluting keys are data, not structure", async () => {
  // A leaf is attacker-influenced JSON. `__proto__` and `constructor` must be
  // hashed as ordinary members and must not reach any prototype.
  const hostile = JSON.parse('{"__proto__": {"polluted": true}, "constructor": {"x": 1}}');
  const before = /** @type {any} */ ({}).polluted;

  const { leafHash } = await import("../src/merkle.js");
  const hash = await leafHash(hostile);

  assert.equal(hash.length, 32);
  assert.equal(/** @type {any} */ ({}).polluted, before, "hashing a leaf polluted Object.prototype");

  const { canonicalize } = await import("../src/canonicalize.js");
  assert.equal(canonicalize(hostile), '{"__proto__":{"polluted":true},"constructor":{"x":1}}');
});

test("a leaf with a __proto__ key hashes differently from one without", async () => {
  const { leafHash } = await import("../src/merkle.js");
  const a = await leafHash(JSON.parse('{"a":1,"__proto__":{"b":2}}'));
  const b = await leafHash({ a: 1 });
  assert.notDeepEqual(a, b);
});

test("merkleRoot and the proof builders reject malformed leaf sets", async () => {
  await assert.rejects(() => merkleRoot(/** @type {any} */ ("not an array")));
  await assert.rejects(() => merkleRoot(/** @type {any} */ ([new Uint8Array(31)])));
  await assert.rejects(() => merkleRoot(/** @type {any} */ ([null])));

  const set = await leaves(4);
  await assert.rejects(() => inclusionProof(4, set), RangeError);
  await assert.rejects(() => inclusionProof(-1, set), RangeError);
  await assert.rejects(() => inclusionProof(/** @type {any} */ ("0"), set), RangeError);
});

test("a huge claimed tree size does not hang or allocate", async () => {
  const set = await leaves(4);
  const root = await merkleRoot(set);
  const proof = await inclusionProof(0, set);

  // The proof is two nodes; the claimed size says it should be about 40.
  // Verification must fail on the arithmetic, not attempt to build anything.
  const started = Date.now();
  assert.equal(await verifyInclusion(set[0], 0, 2 ** 40, proof, root), false);
  assert.ok(Date.now() - started < 1000, "verification of a huge tree size was not immediate");
});
