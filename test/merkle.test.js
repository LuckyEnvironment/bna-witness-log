// SPDX-License-Identifier: Apache-2.0

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import { fileURLToPath } from "node:url";
import {
  consistencyProof,
  inclusionProof,
  merkleRoot,
  verifyConsistency,
  verifyInclusion
} from "../src/merkle.js";
import { sha256Prefixed } from "../src/hash.js";

const vectors = JSON.parse(
  readFileSync(fileURLToPath(new URL("./fixtures/rfc6962-vectors.json", import.meta.url)), "utf8")
);

/**
 * @param {string} hex
 * @returns {Uint8Array}
 */
function fromHex(hex) {
  const bytes = new Uint8Array(hex.length / 2);
  for (let index = 0; index < bytes.length; index += 1) {
    bytes[index] = Number.parseInt(hex.slice(index * 2, index * 2 + 2), 16);
  }
  return bytes;
}

/**
 * @param {Uint8Array} bytes
 * @returns {string}
 */
function toHex(bytes) {
  return Array.from(bytes, (byte) => byte.toString(16).padStart(2, "0")).join("");
}

/** The reference leaf hashes: SHA-256(0x00 || entry) over the raw CT entries. */
const referenceLeaves = await Promise.all(
  vectors.entries.map((/** @type {string} */ entry) => sha256Prefixed(0x00, [fromHex(entry)]))
);

/* ============================================================
   The acceptance gate
   ============================================================ */

test("merkleRoot reproduces the published RFC 6962 roots for tree sizes 1 through 8", async () => {
  for (let size = 1; size <= 8; size += 1) {
    const root = await merkleRoot(referenceLeaves.slice(0, size));
    assert.equal(
      toHex(root),
      vectors.roots[size - 1],
      `tree size ${size} does not match the published reference root`
    );
  }
});

test("the empty tree hashes to SHA-256 of the empty string", async () => {
  assert.equal(toHex(await merkleRoot([])), vectors.emptyRoot);
});

/* ============================================================
   Exhaustive proof round-trips
   ============================================================ */

test("every inclusion proof verifies, for every leaf of every tree size 1..64", async () => {
  const leaves = await manyLeaves(64);
  let checked = 0;

  for (let n = 1; n <= 64; n += 1) {
    const subset = leaves.slice(0, n);
    const root = await merkleRoot(subset);

    for (let m = 0; m < n; m += 1) {
      const proof = await inclusionProof(m, subset);
      assert.ok(
        await verifyInclusion(subset[m], m, n, proof, root),
        `inclusion proof failed for leaf ${m} of ${n}`
      );
      checked += 1;
    }
  }

  assert.equal(checked, 2080, "expected 2080 (index, size) pairs");
});

test("every consistency proof verifies, for every oldSize < newSize in 1..64", async () => {
  const leaves = await manyLeaves(64);
  let checked = 0;

  for (let newSize = 1; newSize <= 64; newSize += 1) {
    const subset = leaves.slice(0, newSize);
    const newRoot = await merkleRoot(subset);

    for (let oldSize = 1; oldSize <= newSize; oldSize += 1) {
      const oldRoot = await merkleRoot(leaves.slice(0, oldSize));
      const proof = await consistencyProof(oldSize, subset);
      assert.ok(
        await verifyConsistency(oldSize, oldRoot, newSize, newRoot, proof),
        `consistency proof failed for ${oldSize} -> ${newSize}`
      );
      checked += 1;
    }
  }

  assert.equal(checked, 2080);
});

/* ============================================================
   Tamper detection — the property the log exists for
   ============================================================ */

test("mutating any single leaf changes the root at a fixed tree size", async () => {
  const leaves = await manyLeaves(16);
  const root = await merkleRoot(leaves);

  for (let index = 0; index < leaves.length; index += 1) {
    const mutated = leaves.map((leaf) => leaf.slice());
    mutated[index][0] ^= 0x01;
    const mutatedRoot = await merkleRoot(mutated);
    assert.notEqual(toHex(mutatedRoot), toHex(root), `leaf ${index} did not affect the root`);
  }
});

test("no proof from a mutated tree verifies against the original root", async () => {
  const leaves = await manyLeaves(16);
  const root = await merkleRoot(leaves);

  const mutated = leaves.map((leaf) => leaf.slice());
  mutated[7][0] ^= 0x01;

  for (let index = 0; index < mutated.length; index += 1) {
    const proof = await inclusionProof(index, mutated);
    assert.equal(
      await verifyInclusion(mutated[index], index, mutated.length, proof, root),
      false,
      `a proof from the mutated tree verified against the original root at ${index}`
    );
  }
});

test("a leaf swapped into another position does not verify", async () => {
  const leaves = await manyLeaves(8);
  const root = await merkleRoot(leaves);
  const proof = await inclusionProof(3, leaves);

  assert.equal(await verifyInclusion(leaves[3], 3, 8, proof, root), true);
  assert.equal(await verifyInclusion(leaves[4], 3, 8, proof, root), false);
  assert.equal(await verifyInclusion(leaves[3], 4, 8, proof, root), false);
});

test("consistency fails when the older tree is not a prefix of the newer one", async () => {
  const leaves = await manyLeaves(16);
  const forked = leaves.map((leaf) => leaf.slice());
  forked[2][0] ^= 0x01;

  const oldRoot = await merkleRoot(leaves.slice(0, 5));
  const forkedRoot = await merkleRoot(forked);
  const proof = await consistencyProof(5, forked);

  assert.equal(await verifyConsistency(5, oldRoot, 16, forkedRoot, proof), false);
});

test("a truncated log cannot produce a consistency proof against what it published", async () => {
  const leaves = await manyLeaves(16);
  const publishedRoot = await merkleRoot(leaves.slice(0, 12));

  // The operator drops leaf 4 and rebuilds. Sizes still look plausible.
  const truncated = [...leaves.slice(0, 4), ...leaves.slice(5, 16)];
  const truncatedRoot = await merkleRoot(truncated);
  const proof = await consistencyProof(12, truncated);

  assert.equal(await verifyConsistency(12, publishedRoot, 15, truncatedRoot, proof), false);
});

/**
 * Distinct, deterministic leaf hashes.
 *
 * @param {number} count
 * @returns {Promise<Uint8Array[]>}
 */
function manyLeaves(count) {
  return Promise.all(
    Array.from({ length: count }, (_unused, index) =>
      sha256Prefixed(0x00, [new TextEncoder().encode(`leaf-${index}`)])
    )
  );
}
