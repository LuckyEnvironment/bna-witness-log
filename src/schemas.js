// SPDX-License-Identifier: Apache-2.0

/**
 * The published JSON shapes, as data.
 *
 * These are declared here rather than read from `schemas/*.json` because this
 * package must run unmodified in a browser, and `node:fs` does not exist
 * there. The committed `.json` files are generated from these objects and a
 * drift test fails if the two diverge, so there is one source and two
 * consumers rather than two sources.
 */

export const LEAF_VERSION = "1.0.0";

const SHA256_PATTERN = "^sha256:[0-9a-f]{64}$";

/**
 * RFC 3339 UTC, as `probe-summary-1.0.0` already expresses it.
 *
 * `format` is not used anywhere in these schemas. The dependency-free
 * validator in `@bna/probe-protocol` refuses keywords it does not implement,
 * and `format` is annotation-only in JSON Schema 2020-12 — a validator may
 * ignore it entirely. A constraint that some validators enforce and others
 * silently skip is not a published contract, so the constraint is written as a
 * pattern that every validator applies.
 */
const TIMESTAMP_PATTERN = "^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\\.[0-9]+)?Z$";

const URL_PATTERN = "^https?://";

/** 16 random bytes, base64url, unpadded. */
const NONCE_PATTERN = "^[A-Za-z0-9_-]{22}$";

/**
 * One HTTP probe, as committed to the log.
 *
 * `grade` is deliberately **not** a member of this object. An evidence grade
 * changes over the leaf's life — a `logged` leaf becomes `disputed` when a
 * contradiction is filed and `poisoned` if it is upheld — and anything inside
 * the leaf is inside the hash. A mutable field here would change the leaf hash
 * every time a grade moved, breaking every inclusion proof ever issued for it
 * and making an honest regrade indistinguishable from tampering. Grades travel
 * alongside the leaf instead; see the score bundle.
 */
export const OBSERVATION_LEAF_SCHEMA = Object.freeze({
  $schema: "https://json-schema.org/draft/2020-12/schema",
  $id: "https://bna.dev/schemas/observation-leaf/1.0.0.json",
  title: "BNA observation leaf",
  description:
    "One HTTP probe, committed to the witness log before it may affect a score. Hashed as SHA-256(0x00 || RFC 8785 canonical JSON of this object).",
  type: "object",
  additionalProperties: false,
  required: [
    "leafVersion",
    "type",
    "target",
    "agentId",
    "targetKeyId",
    "vantage",
    "probeKeyId",
    "nonce",
    "requestedAt",
    "method",
    "outcome",
    "reason",
    "status",
    "ms",
    "responseDigest",
    "receipt"
  ],
  properties: {
    leafVersion: { const: "1.0.0" },
    type: { const: "observation" },
    target: { type: "string", pattern: URL_PATTERN },
    agentId: {
      type: ["string", "null"],
      description:
        "The registered agent this observation is about, or null when there is none — a local `bna probe` of an arbitrary URL, for instance. Null is the honest value: inventing an identifier so the field could be a string would put a fabricated fact in the log. A leaf with a null agentId cannot appear in any agent's score bundle, so it can never contribute to a published number."
    },
    targetKeyId: {
      type: ["string", "null"],
      description: "The kid from the target's x-bna.probe-key, or null if it declares none."
    },
    vantage: {
      type: "string",
      minLength: 1,
      description: "The specific origin the probe left from, not the region set."
    },
    probeKeyId: { type: "string", minLength: 1 },
    nonce: {
      type: "string",
      pattern: NONCE_PATTERN,
      description:
        "16 cryptographically random bytes, base64url unpadded. Generated and committed before the request is sent, so it cannot be minted afterwards to match a story."
    },
    requestedAt: {
      type: "string",
      pattern: TIMESTAMP_PATTERN,
      description: "When the request left. Fixed before the outcome is known."
    },
    method: { enum: ["GET", "HEAD"] },
    outcome: {
      enum: ["success", "failure", "not_attempted"],
      description: "probe-protocol SPEC.md section 2.2."
    },
    reason: { type: ["string", "null"] },
    status: { type: ["integer", "null"], minimum: 100, maximum: 599 },
    ms: { type: "integer", minimum: 0 },
    responseDigest: {
      type: ["string", "null"],
      pattern: SHA256_PATTERN,
      description:
        "SHA-256 over a normalised response head only — never the body. The status line, then a fixed allowlist of headers, lowercased and sorted. This is a retention commitment: no payload is retained, so the log cannot become a copy of what agents returned."
    },
    receipt: {
      type: ["string", "null"],
      description:
        "The BNA-Probe-Receipt response header, stored verbatim. Not verified at this milestone."
    }
  }
});

/**
 * A vendor's claim that a logged observation is wrong or never happened.
 *
 * Filed as a typed leaf in the same tree as the thing it accuses, so it
 * inherits that tree's tamper-evidence: dropping a contradiction rewrites the
 * tree and breaks every consistency proof against it.
 */
export const CONTRADICTION_LEAF_SCHEMA = Object.freeze({
  $schema: "https://json-schema.org/draft/2020-12/schema",
  $id: "https://bna.dev/schemas/contradiction-leaf/1.0.0.json",
  title: "BNA contradiction leaf",
  description: "A claim, by the observed party, that a logged observation is false.",
  type: "object",
  additionalProperties: false,
  required: ["leafVersion", "type", "leafHash", "claimant", "class", "weight", "evidence", "filedAt", "signature"],
  properties: {
    leafVersion: { const: "1.0.0" },
    type: { const: "contradiction" },
    leafHash: {
      type: "string",
      pattern: SHA256_PATTERN,
      description: "The accused observation leaf."
    },
    claimant: { type: "string", minLength: 1 },
    class: { enum: ["no_such_request", "status_mismatch", "timing_mismatch", "receipt_forged"] },
    weight: {
      enum: ["full", "advisory"],
      description:
        "`full` is a filing signed by the key the accused agent's card publishes — the measured party saying BNA got it wrong. `advisory` is anyone else. Both are logged; only `full` starts the 30-day clock and only `full` marks a leaf disputed, because letting any passer-by put a leaf on the path to exclusion is the abuse this distinction exists to prevent."
    },
    evidence: {
      type: "object",
      additionalProperties: false,
      required: ["statement"],
      properties: {
        accessLogExcerpt: { type: ["string", "null"], pattern: SHA256_PATTERN },
        statement: { type: "string", minLength: 1 }
      }
    },
    filedAt: { type: "string", pattern: TIMESTAMP_PATTERN },
    signature: { type: "string", minLength: 1 }
  }
});

/** A signed tree head. */
export const STH_SCHEMA = Object.freeze({
  $schema: "https://json-schema.org/draft/2020-12/schema",
  $id: "https://bna.dev/schemas/signed-tree-head/1.0.0.json",
  title: "BNA signed tree head",
  description: "The log's commitment to its contents at one size.",
  type: "object",
  additionalProperties: false,
  required: ["logId", "treeSize", "rootHash", "timestamp", "signature"],
  properties: {
    logId: { type: "string", minLength: 1 },
    treeSize: { type: "integer", minimum: 0 },
    rootHash: { type: "string", pattern: SHA256_PATTERN },
    timestamp: { type: "string", pattern: TIMESTAMP_PATTERN },
    signature: { type: "string", minLength: 1 }
  }
});

/**
 * A decision on a filed contradiction.
 *
 * Every transition is itself a leaf in the same tree, so a resolution inherits
 * the tamper-evidence of the thing it decides and cannot be quietly replaced.
 * `timeout` is recorded like any other outcome even though nobody acted: the
 * absence of a response within 30 days is the decision, and it resolves against
 * BNA.
 */
export const RESOLUTION_LEAF_SCHEMA = Object.freeze({
  $schema: "https://json-schema.org/draft/2020-12/schema",
  $id: "https://bna.dev/schemas/resolution-leaf/1.0.0.json",
  title: "BNA contradiction resolution",
  description: "One state transition on a filed contradiction, recorded as a leaf.",
  type: "object",
  additionalProperties: false,
  required: ["leafVersion", "type", "contradictionHash", "state", "decidedAt", "reason"],
  properties: {
    leafVersion: { const: "1.0.0" },
    type: { const: "resolution" },
    contradictionHash: { type: "string", minLength: 1 },
    state: {
      enum: ["withdrawn", "upheld", "timeout"],
      description:
        "`withdrawn` — BNA produced the receipt, or the claimant retracted. `upheld` — the accused leaf is regraded poisoned, excluded from every score and retained forever. `timeout` — no response within 30 days, which resolves as upheld."
    },
    decidedAt: { type: "string", pattern: TIMESTAMP_PATTERN },
    reason: { type: "string", minLength: 1 },
    signature: { type: ["string", "null"] }
  }
});

/** The evidence grades. `unlogged` is absent by construction: it may not be published. */
const GRADES = ["attested", "logged", "disputed", "poisoned"];

/**
 * A schema prepared for embedding under `$defs`.
 *
 * The bundle references the leaf and tree-head shapes as local `$defs` rather
 * than by their published `$id`. Absolute references would oblige a verifier
 * to fetch a schema over the network in order to check a bundle offline, which
 * defeats the point — and the dependency-free validator in `@bna/probe-protocol`
 * deliberately resolves only local pointers. Embedding the same objects keeps
 * one source: there is no second copy to drift.
 *
 * @param {Record<string, unknown>} schema
 * @returns {Record<string, unknown>}
 */
function embed(schema) {
  const rest = { ...schema };
  delete rest.$schema;
  delete rest.$id;
  return rest;
}

/**
 * The object that ties the log to a published number.
 *
 * `leaves` carries whole leaves rather than the hashes the design sketch
 * showed. A verifier that is handed only hashes cannot re-derive the score
 * from them — step 3 needs each leaf's outcome and duration — and a verifier
 * handed a hash BNA computed is trusting the arithmetic it came to check. With
 * whole leaves it computes each hash itself, so steps 1 and 3 are both real.
 */
export const SCORE_BUNDLE_SCHEMA = Object.freeze({
  $schema: "https://json-schema.org/draft/2020-12/schema",
  $id: "https://bna.dev/schemas/score-bundle/1.0.0.json",
  title: "BNA score bundle",
  description:
    "Everything needed to verify a published score offline: the leaves it was computed from, the tree head they are committed to, and the arithmetic claimed over them.",
  type: "object",
  additionalProperties: false,
  required: ["agentId", "period", "sth", "leaves", "derived", "grades", "methodologyVersion"],
  $defs: {
    signedTreeHead: embed(STH_SCHEMA),
    observationLeaf: embed(OBSERVATION_LEAF_SCHEMA)
  },
  properties: {
    agentId: { type: "string", minLength: 1 },
    period: {
      type: "object",
      additionalProperties: false,
      required: ["from", "to"],
      properties: {
        from: { type: "string", pattern: TIMESTAMP_PATTERN },
        to: { type: "string", pattern: TIMESTAMP_PATTERN }
      }
    },
    sth: { $ref: "#/$defs/signedTreeHead" },
    leaves: {
      type: "array",
      items: {
        type: "object",
        additionalProperties: false,
        required: ["leaf", "index", "grade", "proof"],
        properties: {
          leaf: { $ref: "#/$defs/observationLeaf" },
          index: { type: "integer", minimum: 0 },
          grade: { enum: GRADES },
          proof: {
            type: "array",
            items: { type: "string", pattern: SHA256_PATTERN },
            description: "Inclusion proof for this leaf against sth.rootHash."
          }
        }
      }
    },
    derived: {
      type: "object",
      additionalProperties: false,
      required: [
        "requested",
        "attempted",
        "success",
        "failure",
        "notAttempted",
        "uptimePct",
        "avgLatencyMs"
      ],
      properties: {
        requested: { type: "integer", minimum: 0 },
        attempted: { type: "integer", minimum: 0 },
        success: { type: "integer", minimum: 0 },
        failure: { type: "integer", minimum: 0 },
        notAttempted: { type: "integer", minimum: 0 },
        uptimePct: {
          type: ["number", "null"],
          minimum: 0,
          maximum: 100,
          description: "Null when attempted is 0. Never 0 — see SPEC.md section 2.3."
        },
        avgLatencyMs: { type: ["integer", "null"], minimum: 0 }
      }
    },
    grades: {
      type: "object",
      additionalProperties: false,
      required: GRADES,
      properties: Object.fromEntries(GRADES.map((grade) => [grade, { type: "integer", minimum: 0 }]))
    },
    methodologyVersion: { type: "string", minLength: 1 },
    signature: { type: "string", minLength: 1 }
  }
});

/** Every committed schema, by file name. The drift test and the generator use this. */
export const SCHEMAS = Object.freeze({
  "observation-leaf-1.0.0.schema.json": OBSERVATION_LEAF_SCHEMA,
  "contradiction-leaf-1.0.0.schema.json": CONTRADICTION_LEAF_SCHEMA,
  "signed-tree-head-1.0.0.schema.json": STH_SCHEMA,
  "resolution-leaf-1.0.0.schema.json": RESOLUTION_LEAF_SCHEMA,
  "score-bundle-1.0.0.schema.json": SCORE_BUNDLE_SCHEMA
});
