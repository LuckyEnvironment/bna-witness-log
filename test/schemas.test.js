// SPDX-License-Identifier: Apache-2.0

import assert from "node:assert/strict";
import { readFileSync, readdirSync } from "node:fs";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { LEAF_VERSION, SCHEMAS } from "../src/schemas.js";

/**
 * The schemas exist twice: as objects in `src/schemas.js`, which the browser
 * can import, and as `.json` files, which a third party can read without
 * running any of our code. Two copies of a published contract is exactly the
 * arrangement that drifts, so the drift is a test failure rather than
 * something to notice later.
 */

const schemaDirectory = new URL("../schemas/", import.meta.url);

/**
 * @param {string} name
 * @returns {unknown}
 */
function readCommitted(name) {
  return JSON.parse(readFileSync(fileURLToPath(new URL(name, schemaDirectory)), "utf8"));
}

test("every committed schema file matches its source object exactly", () => {
  for (const [name, schema] of Object.entries(SCHEMAS)) {
    assert.deepEqual(
      readCommitted(name),
      JSON.parse(JSON.stringify(schema)),
      `schemas/${name} has drifted from src/schemas.js — regenerate it`
    );
  }
});

test("the schemas directory holds exactly the committed set and nothing else", () => {
  const onDisk = readdirSync(fileURLToPath(schemaDirectory))
    .filter((name) => name.endsWith(".json"))
    .sort();
  assert.deepEqual(onDisk, Object.keys(SCHEMAS).sort());
});

test("each schema declares the $id it is published under", () => {
  for (const [name, schema] of Object.entries(SCHEMAS)) {
    const version = name.match(/-(\d+\.\d+\.\d+)\.schema\.json$/)?.[1];
    assert.ok(version, `${name} does not encode a version in its file name`);
    assert.ok(
      String(/** @type {any} */ (schema).$id).endsWith(`/${version}.json`),
      `${name} declares an $id that disagrees with its file name`
    );
  }
});

test("the leaf schemas pin the leaf version this package writes", () => {
  assert.equal(LEAF_VERSION, "1.0.0");
  for (const name of ["observation-leaf-1.0.0.schema.json", "contradiction-leaf-1.0.0.schema.json"]) {
    assert.equal(/** @type {any} */ (SCHEMAS[name]).properties.leafVersion.const, LEAF_VERSION);
  }
});

test("the observation leaf does not carry a grade", () => {
  // A grade changes over a leaf's life; anything inside the leaf is inside the
  // hash. If a grade lived here, an honest regrade would change the leaf hash
  // and break every inclusion proof already issued for it — making a normal
  // operation indistinguishable from tampering.
  const properties = /** @type {any} */ (SCHEMAS["observation-leaf-1.0.0.schema.json"]).properties;
  assert.equal(properties.grade, undefined);
  assert.equal(/** @type {any} */ (SCHEMAS["observation-leaf-1.0.0.schema.json"]).additionalProperties, false);
});

test("uptimePct and avgLatencyMs are nullable in the bundle, never merely zero", () => {
  // SPEC.md section 2.3: when nothing was attempted there is no availability
  // to report, and reporting 0 would claim a measured total outage.
  const derived = /** @type {any} */ (SCHEMAS["score-bundle-1.0.0.schema.json"]).properties.derived;
  assert.ok(derived.properties.uptimePct.type.includes("null"));
  assert.ok(derived.properties.avgLatencyMs.type.includes("null"));
});
