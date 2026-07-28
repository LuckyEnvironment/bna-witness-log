// SPDX-License-Identifier: Apache-2.0

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import { fileURLToPath } from "node:url";
import {
  b64urlDecode,
  b64urlEncode,
  parseCompactJws,
  signCompactJws,
  verifyCompactJws
} from "../src/jws.js";

const fixture = JSON.parse(
  readFileSync(fileURLToPath(new URL("./fixtures/jws-vectors.json", import.meta.url)), "utf8")
);

test("every shared vector is reproduced byte for byte", async () => {
  for (const vector of fixture.vectors) {
    const key = fixture.keys[vector.algorithm].private;
    const token = await signCompactJws(vector.payload, {
      algorithm: vector.algorithm,
      privateKey: key,
      keyId: vector.keyId
    });
    assert.equal(
      token,
      vector.token,
      `${vector.algorithm} vector for nonce ${vector.payload.nonce} did not reproduce`
    );
  }
});

test("every shared vector verifies against its public key", async () => {
  for (const vector of fixture.vectors) {
    const result = await verifyCompactJws(vector.token, fixture.keys[vector.algorithm].public);
    assert.equal(result.valid, true, `${vector.algorithm}: ${result.reason}`);
    assert.deepEqual(result.payload, vector.payload);
  }
});

test("a vector does not verify against the other algorithm's key", async () => {
  const ed = fixture.vectors.find((/** @type {any} */ v) => v.algorithm === "EdDSA");
  const rs = fixture.vectors.find((/** @type {any} */ v) => v.algorithm === "RS256");

  assert.equal((await verifyCompactJws(ed.token, fixture.keys.RS256.public)).valid, false);
  assert.equal((await verifyCompactJws(rs.token, fixture.keys.EdDSA.public)).valid, false);
});

test("base64url round-trips and rejects anything that is not strict base64url", () => {
  for (let length = 0; length < 40; length += 1) {
    const bytes = new Uint8Array(length).map((_unused, index) => (index * 37 + length) % 256);
    const encoded = b64urlEncode(bytes);
    assert.match(encoded, /^[A-Za-z0-9_-]*$/, "encoder emitted a non-base64url character");
    assert.deepEqual(b64urlDecode(encoded), bytes, `round trip failed at length ${length}`);
  }

  // Padding, standard-alphabet characters and whitespace are all refused: two
  // encodings of the same bytes would mean two hashes for the same receipt.
  for (const bad of ["aGVsbG8=", "a+b/c", "ab cd", "!!!!", "a"]) {
    assert.equal(b64urlDecode(bad), null, `accepted ${JSON.stringify(bad)}`);
  }
});

test("parsing refuses unsupported and absent algorithms before any key is consulted", () => {
  const [vector] = fixture.vectors;
  const [, payload, signature] = vector.token.split(".");

  for (const header of [
    { alg: "none" },
    { alg: "none", typ: "JOSE" },
    { alg: "HS256" },
    { alg: "ES256" },
    { alg: "" },
    { alg: 1 },
    { typ: "JOSE" },
    {}
  ]) {
    const encoded = b64urlEncode(new TextEncoder().encode(JSON.stringify(header)));
    assert.equal(
      parseCompactJws(`${encoded}.${payload}.${signature}`),
      null,
      `parser accepted alg ${JSON.stringify(header.alg)}`
    );
  }
});

test("parsing returns null for malformed tokens rather than throwing", () => {
  const [vector] = fixture.vectors;
  const malformed = [
    null,
    undefined,
    "",
    "a",
    "a.b",
    "a.b.c.d",
    "....",
    vector.token.slice(0, -1) + "!", // non-base64url signature character
    vector.token.split(".").slice(0, 2).join("."),
    `.${vector.token.split(".").slice(1).join(".")}`, // empty header
    `${vector.token.split(".")[0]}.${vector.token.split(".")[1]}.`, // empty signature
    42,
    {},
    []
  ];
  for (const token of malformed) {
    assert.doesNotThrow(() => parseCompactJws(/** @type {any} */ (token)));
    assert.equal(parseCompactJws(/** @type {any} */ (token)), null, `accepted ${JSON.stringify(token)}`);
  }
});

test("a tampered payload does not verify", async () => {
  const vector = fixture.vectors[0];
  const [header, , signature] = vector.token.split(".");
  const forged = { ...vector.payload, status: 500 };
  const encoded = b64urlEncode(new TextEncoder().encode(JSON.stringify(forged)));

  const result = await verifyCompactJws(
    `${header}.${encoded}.${signature}`,
    fixture.keys.EdDSA.public
  );
  assert.equal(result.valid, false);
});

test("verifyCompactJws returns a verdict for hostile input, never throws", async () => {
  for (const token of [null, undefined, "", 0, {}, [], "a.b.c", "..", Symbol("x")]) {
    for (const key of [null, undefined, {}, [], "key", fixture.keys.EdDSA.public]) {
      const result = await verifyCompactJws(/** @type {any} */ (token), /** @type {any} */ (key));
      assert.equal(result.valid, false);
      assert.equal(typeof result.reason, "string");
    }
  }
});

test("a detached token is refused where an attached one is required", async () => {
  const vector = fixture.vectors[0];
  const [header, , signature] = vector.token.split(".");
  const result = await verifyCompactJws(`${header}..${signature}`, fixture.keys.EdDSA.public);
  assert.equal(result.valid, false);
  assert.match(String(result.reason), /detached/);
});
