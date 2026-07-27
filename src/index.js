// SPDX-License-Identifier: Apache-2.0

/**
 * @bna/witness-log — the RFC 6962 construction behind BNA's transparency log.
 *
 * Two kinds of function live here, and the difference in their contracts is
 * deliberate:
 *
 * **Builders** — `canonicalize`, `leafHash`, `merkleRoot`, `inclusionProof`,
 * `consistencyProof` — throw on input they cannot represent. They run on
 * BNA's side, on data BNA controls, and a leaf whose bytes nobody can
 * reproduce must never be constructed.
 *
 * **Verifiers** — `verifyInclusion`, `verifyConsistency` — never throw. They
 * run on a sceptic's machine against bytes BNA handed them, so their contract
 * has to hold for bytes chosen by someone trying to break them. Every
 * malformed, hostile or nonsensical input returns `false`.
 *
 * All hashing functions are asynchronous. WebCrypto has no synchronous digest,
 * and the alternative — shipping our own SHA-256 so the calls could stay
 * synchronous — would put the most security-critical line in a transparency
 * log in unreviewed code we wrote. See `src/hash.js`.
 */

export { canonicalize } from "./canonicalize.js";

export {
  consistencyProof,
  inclusionProof,
  leafHash,
  merkleRoot,
  nodeHash,
  verifyConsistency,
  verifyInclusion
} from "./merkle.js";

export {
  CONTRADICTION_LEAF_SCHEMA,
  LEAF_VERSION,
  OBSERVATION_LEAF_SCHEMA,
  SCHEMAS,
  SCORE_BUNDLE_SCHEMA,
  STH_SCHEMA
} from "./schemas.js";
