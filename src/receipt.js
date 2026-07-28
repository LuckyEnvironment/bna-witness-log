// SPDX-License-Identifier: Apache-2.0

import { verifyCompactJws } from "./jws.js";

/**
 * Receipt verification and evidence grading — SURFACE-05 §4.
 *
 * A receipt is the observed party's countersignature over a probe: BNA says
 * *I asked*, the vendor says *I answered*, and neither half can be forged by
 * the other.
 *
 * The doctrine that governs this file, and which the tests enforce: **a vendor
 * who does not implement receipts is not penalised.** No receipt means the leaf
 * grades `logged` instead of `attested`. It does not mean `failed`, it does not
 * down-weight anything, and it must never touch a number. Absence of evidence
 * is not evidence of absence — the same rule as the `----` state in a card
 * verdict. The moment a missing receipt costs a vendor score, receipts stop
 * being a transparency mechanism and become a compliance tax, and BNA has
 * turned its own accountability feature into leverage over the people it rates.
 */

/** Default upper bound on how long after `requestedAt` a receipt may be dated. */
export const DEFAULT_DEADLINE_MS = 8_000;

/** Default tolerance for clock skew between BNA and the vendor, either side. */
export const DEFAULT_SKEW_MS = 120_000;

/**
 * @param {unknown} value
 * @returns {number | null} epoch milliseconds, or null if unparseable
 */
function instant(value) {
  if (typeof value !== "string") return null;
  const parsed = Date.parse(value);
  return Number.isNaN(parsed) ? null : parsed;
}

/**
 * @typedef {{
 *   valid: boolean,
 *   reason: string | null,
 *   statusAgrees: boolean
 * }} ReceiptVerdict
 */

/**
 * @param {string} reason
 * @returns {ReceiptVerdict}
 */
function invalid(reason) {
  return { valid: false, reason, statusAgrees: false };
}

/**
 * Verify the receipt carried by an observation leaf.
 *
 * Never throws, for any input. This runs against a header value supplied by
 * the party being measured — the one party with a motive to feed it something
 * malformed — so every failure is a verdict rather than an exception.
 *
 * @param {unknown} leaf an observation leaf, with `receipt` set or null
 * @param {unknown} jwk the public JWK from the card's `x-bna.probe-key`
 * @param {{ deadlineMs?: number, skewMs?: number }} [options]
 * @returns {Promise<ReceiptVerdict>}
 */
export async function verifyReceipt(leaf, jwk, options = {}) {
  try {
    if (typeof leaf !== "object" || leaf === null || Array.isArray(leaf)) {
      return invalid("not an observation leaf");
    }
    const observation = /** @type {Record<string, any>} */ (leaf);

    if (observation.receipt === null || observation.receipt === undefined) {
      return invalid("no receipt was offered");
    }
    if (typeof jwk !== "object" || jwk === null || Array.isArray(jwk)) {
      return invalid("the card declares no usable probe key");
    }

    // The key must be the one the leaf names. A receipt signed by some other
    // key the vendor happens to control is not an attestation of this probe.
    const declaredKeyId = observation.targetKeyId;
    const keyId = /** @type {Record<string, any>} */ (jwk).kid;
    if (typeof declaredKeyId === "string" && typeof keyId === "string" && declaredKeyId !== keyId) {
      return invalid(`receipt key ${keyId} is not the key the leaf names (${declaredKeyId})`);
    }

    const checked = await verifyCompactJws(observation.receipt, jwk);
    if (!checked.valid || checked.payload === null) {
      return invalid(checked.reason ?? "the receipt signature does not verify");
    }
    const receipt = checked.payload;

    // The load-bearing check. A valid signature over a *different* nonce is a
    // replay of some earlier probe, not an attestation of this one — so it
    // fails regardless of how good the signature is. Ordering matters here:
    // signature-then-nonce, never nonce-then-signature, because a caller that
    // stopped at "the signature verified" would accept the replay.
    if (typeof receipt.nonce !== "string" || receipt.nonce !== observation.nonce) {
      return invalid("the receipt is for a different nonce — a replay, not an attestation");
    }

    if (typeof receipt.target !== "string" || receipt.target !== observation.target) {
      return invalid("the receipt names a different target");
    }

    const requestedAt = instant(observation.requestedAt);
    const observedAt = instant(receipt.observedAt);
    if (requestedAt === null) return invalid("the leaf has no readable requestedAt");
    if (observedAt === null) return invalid("the receipt has no readable observedAt");

    const deadlineMs = Number.isFinite(options.deadlineMs)
      ? /** @type {number} */ (options.deadlineMs)
      : DEFAULT_DEADLINE_MS;
    const skewMs = Number.isFinite(options.skewMs)
      ? /** @type {number} */ (options.skewMs)
      : DEFAULT_SKEW_MS;

    // The vendor answered the request BNA says it sent, so the receipt must be
    // dated inside the window that request was alive for. Skew is allowed on
    // both sides because the two clocks are independent; a receipt dated before
    // the probe by more than the skew is describing some other event.
    if (observedAt < requestedAt - skewMs) {
      return invalid("the receipt predates the request");
    }
    if (observedAt > requestedAt + deadlineMs + skewMs) {
      return invalid("the receipt is dated after the request window closed");
    }

    // Status disagreement is a real finding, not a verification failure. If
    // BNA logged 503 and the vendor signed 200, exactly one of them is wrong,
    // and that is a contradiction to be surfaced — discarding the receipt here
    // would destroy the evidence that makes it visible.
    const statusAgrees =
      typeof receipt.status === "number" && receipt.status === observation.status;

    return { valid: true, reason: null, statusAgrees };
  } catch {
    return invalid("the receipt could not be processed");
  }
}

/**
 * The evidence grade for a leaf, from the receipt alone.
 *
 * `disputed` and `poisoned` are not decided here: they are the outcome of a
 * contradiction, which is M3, and they arrive from the log rather than from
 * anything computable at this point.
 *
 * @param {unknown} leaf
 * @param {unknown} jwk
 * @param {{ deadlineMs?: number, skewMs?: number }} [options]
 * @returns {Promise<"attested" | "logged">}
 */
export async function gradeLeaf(leaf, jwk, options = {}) {
  const verdict = await verifyReceipt(leaf, jwk, options);
  return verdict.valid ? "attested" : "logged";
}
