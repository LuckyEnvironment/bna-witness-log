// SPDX-License-Identifier: Apache-2.0

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { b64urlEncode, signCompactJws } from "../src/jws.js";
import { gradeLeaf, verifyReceipt } from "../src/receipt.js";

const fixture = JSON.parse(
  readFileSync(fileURLToPath(new URL("./fixtures/jws-vectors.json", import.meta.url)), "utf8")
);

const PUBLIC = fixture.keys.EdDSA.public;
const PRIVATE = fixture.keys.EdDSA.private;
const TARGET = "https://agent.example.com/a2a";
const REQUESTED_AT = "2026-07-27T14:03:22.104Z";

/**
 * @param {Partial<Record<string, any>>} [overrides]
 */
function leafFor(overrides = {}) {
  return {
    leafVersion: "1.0.0",
    type: "observation",
    target: TARGET,
    agentId: "agt_7c1f",
    targetKeyId: PUBLIC.kid,
    vantage: "eu-nl-1",
    probeKeyId: "bna-eu-nl-1-2026q3",
    nonce: "7qGjdDQhvL_k192Z5VqrDA",
    requestedAt: REQUESTED_AT,
    method: "GET",
    outcome: "success",
    reason: null,
    status: 200,
    ms: 84,
    responseDigest: null,
    receipt: null,
    ...overrides
  };
}

/**
 * @param {Partial<Record<string, any>>} [overrides]
 * @param {any} [key]
 */
function receiptFor(overrides = {}, key = PRIVATE) {
  return signCompactJws(
    {
      nonce: "7qGjdDQhvL_k192Z5VqrDA",
      observedAt: "2026-07-27T14:03:22.181Z",
      status: 200,
      target: TARGET,
      ...overrides
    },
    { algorithm: "EdDSA", privateKey: key, keyId: PUBLIC.kid }
  );
}

/* ============================================================
   The happy path
   ============================================================ */

test("a well-formed receipt attests the leaf it was issued for", async () => {
  const leaf = leafFor({ receipt: await receiptFor() });
  const verdict = await verifyReceipt(leaf, PUBLIC);

  assert.equal(verdict.valid, true, String(verdict.reason));
  assert.equal(verdict.reason, null);
  assert.equal(verdict.statusAgrees, true);
  assert.equal(await gradeLeaf(leaf, PUBLIC), "attested");
});

/* ============================================================
   Replay suite — the acceptance gate
   ============================================================ */

test("a validly signed receipt for a different nonce is a replay, not an attestation", async () => {
  // The signature is perfect. The nonce is from some other probe. This is the
  // load-bearing check: a verifier that stopped at "the signature verified"
  // would accept a receipt the vendor minted for an entirely different request.
  const leaf = leafFor({ receipt: await receiptFor({ nonce: "hLgMce4COYWqXT-fZ4VhRw" }) });
  const verdict = await verifyReceipt(leaf, PUBLIC);

  assert.equal(verdict.valid, false);
  assert.match(String(verdict.reason), /replay/);
  assert.equal(await gradeLeaf(leaf, PUBLIC), "logged");
});

test("a receipt replayed from an earlier probe does not attest a later one", async () => {
  const first = leafFor({ receipt: await receiptFor() });
  assert.equal((await verifyReceipt(first, PUBLIC)).valid, true);

  // Same receipt, pasted onto a second probe with its own nonce.
  const second = leafFor({
    nonce: "hLgMce4COYWqXT-fZ4VhRw",
    requestedAt: "2026-07-27T14:04:22.104Z",
    receipt: first.receipt
  });
  assert.equal((await verifyReceipt(second, PUBLIC)).valid, false);
});

test("a receipt dated after the request window has closed is invalid", async () => {
  // Ten minutes late, well past deadline + default skew.
  const leaf = leafFor({ receipt: await receiptFor({ observedAt: "2026-07-27T14:13:22.181Z" }) });
  const verdict = await verifyReceipt(leaf, PUBLIC);

  assert.equal(verdict.valid, false);
  assert.match(String(verdict.reason), /after the request window/);
});

test("a receipt dated before the request is invalid", async () => {
  const leaf = leafFor({ receipt: await receiptFor({ observedAt: "2026-07-27T13:03:22.181Z" }) });
  const verdict = await verifyReceipt(leaf, PUBLIC);

  assert.equal(verdict.valid, false);
  assert.match(String(verdict.reason), /predates/);
});

test("the window is configurable, and skew is honoured on both sides", async () => {
  const late = leafFor({ receipt: await receiptFor({ observedAt: "2026-07-27T14:03:40.000Z" }) });

  // 18s after the request: outside the 8s default deadline + 0 skew...
  assert.equal((await verifyReceipt(late, PUBLIC, { skewMs: 0 })).valid, false);
  // ...inside it once the vendor's clock is allowed to differ.
  assert.equal((await verifyReceipt(late, PUBLIC, { skewMs: 30_000 })).valid, true);
  // ...and inside it if the probe itself was allowed longer.
  assert.equal((await verifyReceipt(late, PUBLIC, { skewMs: 0, deadlineMs: 30_000 })).valid, true);
});

test("a receipt signed by a key the card does not name is invalid", async () => {
  const { generateKeyPairSync } = await import("node:crypto");
  const rogue = generateKeyPairSync("ed25519");
  const roguePrivate = rogue.privateKey.export({ format: "jwk" });

  const leaf = leafFor({ receipt: await receiptFor({}, roguePrivate) });
  const verdict = await verifyReceipt(leaf, PUBLIC);

  assert.equal(verdict.valid, false);
  assert.match(String(verdict.reason), /signature does not verify/);
});

test("a receipt whose kid disagrees with the leaf's targetKeyId is invalid", async () => {
  const leaf = leafFor({ targetKeyId: "some-other-key", receipt: await receiptFor() });
  const verdict = await verifyReceipt(leaf, PUBLIC);

  assert.equal(verdict.valid, false);
  assert.match(String(verdict.reason), /is not the key the leaf names/);
});

test("a receipt naming a different target is invalid", async () => {
  const leaf = leafFor({ receipt: await receiptFor({ target: "https://evil.example.com/a2a" }) });
  const verdict = await verifyReceipt(leaf, PUBLIC);

  assert.equal(verdict.valid, false);
  assert.match(String(verdict.reason), /different target/);
});

test("alg:none is refused even when the payload is otherwise perfect", async () => {
  const encode = (/** @type {unknown} */ value) =>
    b64urlEncode(new TextEncoder().encode(JSON.stringify(value)));

  const header = encode({ alg: "none", typ: "JOSE", kid: PUBLIC.kid });
  const payload = encode({
    nonce: "7qGjdDQhvL_k192Z5VqrDA",
    observedAt: "2026-07-27T14:03:22.181Z",
    status: 200,
    target: TARGET
  });

  for (const token of [`${header}.${payload}.`, `${header}.${payload}.AAAA`, `${header}.${payload}`]) {
    const leaf = leafFor({ receipt: token });
    assert.equal((await verifyReceipt(leaf, PUBLIC)).valid, false, `accepted ${token.slice(-10)}`);
  }
});

test("algorithm substitution — an RSA header over an Ed25519 key — is refused", async () => {
  const vector = fixture.vectors.find((/** @type {any} */ v) => v.algorithm === "EdDSA");
  const [, payload, signature] = vector.token.split(".");
  const header = b64urlEncode(
    new TextEncoder().encode(JSON.stringify({ alg: "RS256", typ: "JOSE", kid: PUBLIC.kid }))
  );

  const leaf = leafFor({ receipt: `${header}.${payload}.${signature}` });
  assert.equal((await verifyReceipt(leaf, PUBLIC)).valid, false);
});

test("an HS256 header, with the public key offered as the shared secret, is refused", async () => {
  // The classic confusion attack: a public key is public, so if HS256 were
  // honoured anyone could mint receipts. HS256 is not in the supported set, so
  // the token dies at parse time and the key is never consulted.
  const header = b64urlEncode(
    new TextEncoder().encode(JSON.stringify({ alg: "HS256", typ: "JOSE", kid: PUBLIC.kid }))
  );
  const payload = b64urlEncode(
    new TextEncoder().encode(
      JSON.stringify({
        nonce: "7qGjdDQhvL_k192Z5VqrDA",
        observedAt: "2026-07-27T14:03:22.181Z",
        status: 200,
        target: TARGET
      })
    )
  );
  const { createHmac } = await import("node:crypto");
  const mac = createHmac("sha256", JSON.stringify(PUBLIC)).update(`${header}.${payload}`).digest();

  const leaf = leafFor({ receipt: `${header}.${payload}.${b64urlEncode(new Uint8Array(mac))}` });
  assert.equal((await verifyReceipt(leaf, PUBLIC)).valid, false);
});

/* ============================================================
   Status disagreement survives verification
   ============================================================ */

test("a status disagreement is a valid receipt with statusAgrees false", async () => {
  // BNA logged 503. The vendor signed 200. Exactly one of them is wrong, and
  // that is a contradiction for M3 to adjudicate — discarding the receipt here
  // would destroy the only evidence that makes it visible.
  const leaf = leafFor({ status: 503, outcome: "failure", receipt: await receiptFor({ status: 200 }) });
  const verdict = await verifyReceipt(leaf, PUBLIC);

  assert.equal(verdict.valid, true, String(verdict.reason));
  assert.equal(verdict.statusAgrees, false);
  // It is still attested: the vendor did sign for this exact probe.
  assert.equal(await gradeLeaf(leaf, PUBLIC), "attested");
});

/* ============================================================
   Absence of a receipt is not a penalty
   ============================================================ */

test("a leaf with no receipt grades logged, and is never an error", async () => {
  const leaf = leafFor({ receipt: null });
  const verdict = await verifyReceipt(leaf, PUBLIC);

  assert.equal(verdict.valid, false);
  assert.equal(verdict.reason, "no receipt was offered");
  assert.equal(await gradeLeaf(leaf, PUBLIC), "logged");
});

test("a card with no probe key grades logged, not failed", async () => {
  const leaf = leafFor({ targetKeyId: null, receipt: await receiptFor() });
  assert.equal(await gradeLeaf(leaf, null), "logged");
  assert.equal(await gradeLeaf(leaf, undefined), "logged");
});

/* ============================================================
   Hostile input
   ============================================================ */

test("verifyReceipt returns a verdict for any input at all", async () => {
  const hostile = [
    null,
    undefined,
    0,
    "",
    "leaf",
    [],
    {},
    { receipt: "" },
    { receipt: "..." },
    { receipt: 42 },
    { receipt: {} },
    { receipt: "a.b.c", nonce: null },
    Object.create(null),
    JSON.parse('{"__proto__":{"polluted":true},"receipt":"a.b.c"}')
  ];
  const keys = [null, undefined, {}, [], "key", 0, PUBLIC, { kty: "RSA" }, { kty: "oct", k: "AAAA" }];

  for (const leaf of hostile) {
    for (const key of keys) {
      const verdict = await verifyReceipt(/** @type {any} */ (leaf), /** @type {any} */ (key));
      assert.equal(verdict.valid, false);
      assert.equal(typeof verdict.reason, "string");
      assert.equal(verdict.statusAgrees, false);
    }
  }
  assert.equal(/** @type {any} */ ({}).polluted, undefined, "verification polluted Object.prototype");
});

test("a truncated or corrupted receipt is invalid, not an exception", async () => {
  const good = await receiptFor();
  const mutations = [
    good.slice(0, good.length - 5),
    good.slice(5),
    good.replace(".", ""),
    `${good}extra`,
    good.toUpperCase()
  ];
  for (const receipt of mutations) {
    const verdict = await verifyReceipt(leafFor({ receipt }), PUBLIC);
    assert.equal(verdict.valid, false);
  }
});
