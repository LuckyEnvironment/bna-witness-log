// SPDX-License-Identifier: Apache-2.0

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { aggregate } from "@bna/probe-protocol";
import { signCompactJws } from "../src/jws.js";
import { gradeLeaf } from "../src/receipt.js";

/**
 * The rule this file exists to enforce, and the reason it is written as a
 * property test rather than a handful of examples:
 *
 *   **An evidence grade must have zero effect on score arithmetic.**
 *
 * A missing receipt is absence of evidence, not evidence of absence. The moment
 * an `attested` leaf is worth more than a `logged` one, receipts stop being a
 * transparency mechanism and become a compliance tax — BNA would have converted
 * its own accountability feature into leverage over the vendors it rates. That
 * inversion will not arrive as an obviously bad change. It will arrive as a
 * reasonable-sounding "attested bonus" in a scoring tweak.
 *
 * This test is what stops it: it computes scores over randomised leaf sets,
 * strips every receipt, and asserts the numbers are bit-identical.
 */

const fixture = JSON.parse(
  readFileSync(fileURLToPath(new URL("./fixtures/jws-vectors.json", import.meta.url)), "utf8")
);

const PUBLIC = fixture.keys.EdDSA.public;
const PRIVATE = fixture.keys.EdDSA.private;
const TARGET = "https://agent.example.com/a2a";

/**
 * A deterministic pseudo-random source. Seeded, so a failure is reproducible —
 * a property test that cannot be replayed is a flake generator.
 *
 * @param {number} seed
 */
function random(seed) {
  let state = seed >>> 0;
  return () => {
    state = (state * 1_664_525 + 1_013_904_223) >>> 0;
    return state / 0x1_0000_0000;
  };
}

const OUTCOMES = /** @type {const} */ (["success", "failure", "not_attempted"]);

/**
 * @param {number} seed
 * @param {number} count
 */
async function randomLeaves(seed, count) {
  const next = random(seed);
  const leaves = [];

  for (let index = 0; index < count; index += 1) {
    const outcome = OUTCOMES[Math.floor(next() * OUTCOMES.length)];
    const requestedAt = new Date(Date.UTC(2026, 5, 1, 0, 0, index)).toISOString();
    const nonce = `n${String(index).padStart(3, "0")}`.padEnd(22, "A");
    const status = outcome === "success" ? 200 : outcome === "failure" ? 503 : 429;
    const ms = Math.floor(next() * 500);

    // Roughly two thirds of the leaves carry a receipt, so a run mixes
    // attested and logged rather than testing one grade at a time.
    const receipt =
      next() < 0.66
        ? await signCompactJws(
            {
              nonce,
              observedAt: new Date(Date.parse(requestedAt) + Math.floor(next() * 3_000)).toISOString(),
              status,
              target: TARGET
            },
            { algorithm: "EdDSA", privateKey: PRIVATE, keyId: PUBLIC.kid }
          )
        : null;

    leaves.push({
      leafVersion: "1.0.0",
      type: "observation",
      target: TARGET,
      agentId: "agt_7c1f",
      targetKeyId: PUBLIC.kid,
      vantage: "eu-nl-1",
      probeKeyId: "bna-eu-nl-1-2026q3",
      nonce,
      requestedAt,
      method: "GET",
      outcome,
      reason: outcome === "not_attempted" ? "rate_limited" : null,
      status,
      ms,
      responseDigest: null,
      receipt
    });
  }
  return leaves;
}

test("stripping every receipt does not move a single derived number", async () => {
  let sawAttested = false;
  let sawLogged = false;

  for (let seed = 1; seed <= 40; seed += 1) {
    const leaves = await randomLeaves(seed, 1 + (seed % 25));

    const withReceipts = aggregate(leaves);
    const withoutReceipts = aggregate(leaves.map((leaf) => ({ ...leaf, receipt: null })));

    assert.deepEqual(
      withoutReceipts,
      withReceipts,
      `seed ${seed}: removing receipts changed the score — an evidence grade has leaked into the arithmetic`
    );

    // JSON identity as well as structural, so a 0 that became a -0, or a
    // number that became a string, is caught too.
    assert.equal(JSON.stringify(withoutReceipts), JSON.stringify(withReceipts), `seed ${seed}`);

    for (const leaf of leaves) {
      const grade = await gradeLeaf(leaf, PUBLIC);
      if (grade === "attested") sawAttested = true;
      if (grade === "logged") sawLogged = true;
    }
  }

  // Guard against the assertion above passing vacuously because no run ever
  // produced a mixture of grades.
  assert.ok(sawAttested, "no attested leaf was generated — the property was not exercised");
  assert.ok(sawLogged, "no logged leaf was generated — the property was not exercised");
});

test("replacing every grade with its opposite does not move a number either", async () => {
  // The stronger form: not just absent receipts, but receipts deliberately
  // invalidated. Whatever the grade turns out to be, the arithmetic is blind.
  for (let seed = 100; seed <= 120; seed += 1) {
    const leaves = await randomLeaves(seed, 12);

    const flipped = leaves.map((leaf) => ({
      ...leaf,
      // A receipt for somebody else's nonce: still present, now graded logged.
      receipt: leaf.receipt === null ? null : leaf.receipt,
      nonce: leaf.receipt === null ? leaf.nonce : `x${leaf.nonce.slice(1)}`
    }));

    const before = aggregate(leaves);
    const after = aggregate(flipped);

    assert.deepEqual(after, before, `seed ${seed}: invalidating receipts changed the score`);
  }
});

test("aggregate never reads a receipt, a grade or a key", () => {
  // A structural backstop for the property tests above: if the scoring function
  // does not mention these fields, it cannot weight them. This is what fails
  // first when someone adds an "attested bonus" to the arithmetic.
  const source = readFileSync(
    fileURLToPath(new URL("../node_modules/@bna/probe-protocol/src/rules.js", import.meta.url)),
    "utf8"
  );
  const aggregateSource = source.slice(source.indexOf("export function aggregate"));

  for (const forbidden of ["receipt", "grade", "attested", "logged", "jwk", "kid"]) {
    assert.equal(
      new RegExp(`\\b${forbidden}\\b`, "i").test(aggregateSource),
      false,
      `aggregate() refers to "${forbidden}" — evidence has entered the arithmetic`
    );
  }
});
