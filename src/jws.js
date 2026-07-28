// SPDX-License-Identifier: Apache-2.0

import { isSupportedAlgorithm, signData, utf8, verifySignature } from "./hash.js";

/**
 * Compact JWS, in the two serialisations BNA uses.
 *
 * **Attached** — `header.payload.signature` — is what a probe receipt uses. The
 * payload has to travel with the signature because the verifier cannot
 * reconstruct it: `observedAt` is the vendor's clock, and the vendor's `status`
 * is precisely the field that may *disagree* with what BNA recorded. A detached
 * payload would make that disagreement inexpressible, and the disagreement is
 * the point (SURFACE-05 §4).
 *
 * **Detached** — `header..signature` — is what `bna probe --sign` uses, where
 * the summary travels beside its signature and re-encoding it would be
 * redundant. That form predates this module; it lives here now so there is one
 * implementation of the JOSE handling rather than two that can drift on exactly
 * the parsing edge cases the replay suite exists to catch.
 *
 * Everything that inspects a token is total: it returns a verdict for any
 * input, including input chosen to break it.
 */

const B64URL = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/** @type {Int16Array} */
const B64URL_REVERSE = (() => {
  const table = new Int16Array(128).fill(-1);
  for (let index = 0; index < B64URL.length; index += 1) {
    table[B64URL.charCodeAt(index)] = index;
  }
  return table;
})();

/**
 * base64url without padding. Written out rather than routed through `Buffer`
 * or `atob`, because this module has to run in both Node and a browser and
 * neither of those is available in both.
 *
 * @param {Uint8Array} bytes
 * @returns {string}
 */
export function b64urlEncode(bytes) {
  let out = "";
  for (let index = 0; index < bytes.length; index += 3) {
    const a = bytes[index];
    const b = bytes[index + 1];
    const c = bytes[index + 2];
    out += B64URL[a >> 2];
    out += B64URL[((a & 0x03) << 4) | ((b ?? 0) >> 4)];
    if (b === undefined) break;
    out += B64URL[((b & 0x0f) << 2) | ((c ?? 0) >> 6)];
    if (c === undefined) break;
    out += B64URL[c & 0x3f];
  }
  return out;
}

/**
 * @param {string} value
 * @returns {Uint8Array | null} null when the input is not strict base64url
 */
export function b64urlDecode(value) {
  if (typeof value !== "string") return null;
  const length = value.length;
  if (length % 4 === 1) return null;

  const bytes = new Uint8Array(Math.floor((length * 3) / 4));
  let written = 0;
  let accumulator = 0;
  let bits = 0;

  for (let index = 0; index < length; index += 1) {
    const code = value.charCodeAt(index);
    const digit = code < 128 ? B64URL_REVERSE[code] : -1;
    // Padding and whitespace are rejected rather than tolerated: two encodings
    // of the same bytes would mean two leaf hashes for the same receipt.
    if (digit < 0) return null;
    accumulator = (accumulator << 6) | digit;
    bits += 6;
    if (bits >= 8) {
      bits -= 8;
      bytes[written] = (accumulator >> bits) & 0xff;
      written += 1;
    }
  }
  return bytes.subarray(0, written);
}

/**
 * @param {string} value
 * @returns {unknown} `undefined` when the segment is not base64url-encoded JSON
 */
function decodeJsonSegment(value) {
  const bytes = b64urlDecode(value);
  if (bytes === null) return undefined;
  try {
    return JSON.parse(new TextDecoder().decode(bytes));
  } catch {
    return undefined;
  }
}

/**
 * @typedef {{
 *   header: Record<string, any>,
 *   payload: Record<string, any> | null,
 *   signingInput: Uint8Array,
 *   signature: Uint8Array,
 *   detached: boolean
 * }} ParsedJws
 */

/**
 * Parse a compact JWS without verifying anything.
 *
 * Returns `null` for anything that is not a well-formed token. Nothing here
 * trusts the header: `alg` is checked against the supported set at parse time
 * so that an unsupported or absent algorithm can never reach a key.
 *
 * @param {unknown} token
 * @returns {ParsedJws | null}
 */
export function parseCompactJws(token) {
  if (typeof token !== "string" || token.length === 0) return null;

  const parts = token.split(".");
  if (parts.length !== 3) return null;
  const [encodedHeader, encodedPayload, encodedSignature] = parts;
  if (!encodedHeader || !encodedSignature) return null;

  const header = decodeJsonSegment(encodedHeader);
  if (typeof header !== "object" || header === null || Array.isArray(header)) return null;

  const algorithm = /** @type {Record<string, unknown>} */ (header).alg;
  // `alg: none` and every other unsupported value die here, before any key is
  // consulted. There is no branch in which the token chooses its own verifier.
  if (typeof algorithm !== "string" || !isSupportedAlgorithm(algorithm)) return null;

  const signature = b64urlDecode(encodedSignature);
  if (signature === null || signature.length === 0) return null;

  const detached = encodedPayload === "";
  let payload = null;
  if (!detached) {
    const decoded = decodeJsonSegment(encodedPayload);
    if (typeof decoded !== "object" || decoded === null || Array.isArray(decoded)) return null;
    payload = /** @type {Record<string, any>} */ (decoded);
  }

  return {
    header: /** @type {Record<string, any>} */ (header),
    payload,
    signingInput: utf8(`${encodedHeader}.${encodedPayload}`),
    signature,
    detached
  };
}

/**
 * Verify an attached compact JWS against a public JWK.
 *
 * @param {unknown} token
 * @param {unknown} jwk
 * @returns {Promise<{ valid: boolean, reason: string | null, header: Record<string, any> | null, payload: Record<string, any> | null }>}
 */
export async function verifyCompactJws(token, jwk) {
  const parsed = parseCompactJws(token);
  if (parsed === null) {
    return { valid: false, reason: "not a well-formed compact JWS in a supported algorithm", header: null, payload: null };
  }
  if (parsed.detached) {
    return { valid: false, reason: "payload is detached; an attached JWS is required here", header: parsed.header, payload: null };
  }
  if (typeof jwk !== "object" || jwk === null || Array.isArray(jwk)) {
    return { valid: false, reason: "no usable public key", header: parsed.header, payload: parsed.payload };
  }

  const ok = await verifySignature(
    parsed.header.alg,
    /** @type {Record<string, unknown>} */ (jwk),
    parsed.signingInput,
    parsed.signature
  );

  return {
    valid: ok,
    reason: ok ? null : "signature does not verify against the declared key",
    header: parsed.header,
    payload: parsed.payload
  };
}

/**
 * Verify a detached compact JWS against a payload supplied out of band.
 *
 * @param {unknown} token
 * @param {unknown} payload the payload the signature is claimed to cover
 * @param {unknown} jwk
 * @returns {Promise<{ valid: boolean, reason: string | null, header: Record<string, any> | null }>}
 */
export async function verifyDetachedJws(token, payload, jwk) {
  const parsed = parseCompactJws(token);
  if (parsed === null) {
    return { valid: false, reason: "not a well-formed compact JWS in a supported algorithm", header: null };
  }
  if (!parsed.detached) {
    return { valid: false, reason: "expected the protected..signature detached form", header: parsed.header };
  }
  if (typeof jwk !== "object" || jwk === null) {
    return { valid: false, reason: "no usable public key", header: parsed.header };
  }

  const encodedHeader = String(token).split(".")[0];
  const signingInput = utf8(`${encodedHeader}.${b64urlEncode(utf8(JSON.stringify(payload)))}`);

  const ok = await verifySignature(
    parsed.header.alg,
    /** @type {Record<string, unknown>} */ (jwk),
    signingInput,
    parsed.signature
  );
  return {
    valid: ok,
    reason: ok ? null : "signature does not verify against the declared key",
    header: parsed.header
  };
}

/**
 * Produce an attached compact JWS.
 *
 * @param {Record<string, unknown>} payload
 * @param {{ algorithm: "EdDSA" | "RS256", privateKey: unknown, keyId?: string }} options
 * @returns {Promise<string>}
 */
export async function signCompactJws(payload, options) {
  const header = {
    alg: options.algorithm,
    typ: "JOSE",
    ...(options.keyId ? { kid: options.keyId } : {})
  };
  const encodedHeader = b64urlEncode(utf8(JSON.stringify(header)));
  const encodedPayload = b64urlEncode(utf8(JSON.stringify(payload)));
  const signature = await signData(
    options.algorithm,
    options.privateKey,
    utf8(`${encodedHeader}.${encodedPayload}`)
  );
  return `${encodedHeader}.${encodedPayload}.${b64urlEncode(signature)}`;
}

/**
 * Produce a detached compact JWS — `header..signature`.
 *
 * @param {Record<string, unknown>} payload
 * @param {{ algorithm: "EdDSA" | "RS256", privateKey: unknown, keyId?: string }} options
 * @returns {Promise<string>}
 */
export async function signDetachedJws(payload, options) {
  const header = {
    alg: options.algorithm,
    typ: "JOSE",
    ...(options.keyId ? { kid: options.keyId } : {})
  };
  const encodedHeader = b64urlEncode(utf8(JSON.stringify(header)));
  const encodedPayload = b64urlEncode(utf8(JSON.stringify(payload)));
  const signature = await signData(
    options.algorithm,
    options.privateKey,
    utf8(`${encodedHeader}.${encodedPayload}`)
  );
  return `${encodedHeader}..${b64urlEncode(signature)}`;
}

/**
 * Prepare a synchronous attached-JWS signer.
 *
 * The protected header is fixed at start-up and encoded once: it cannot vary
 * per request, so encoding it per request would be work done for nothing on a
 * path where the cost is charged to the vendor's own users.
 *
 * @param {{ algorithm: "EdDSA" | "RS256", privateKey: unknown, keyId?: string }} options
 * @returns {Promise<(payload: Record<string, unknown>) => string>}
 */
export async function prepareCompactJwsSigner(options) {
  const { prepareSigner } = await import("./hash.js");
  const signer = await prepareSigner(options.algorithm, options.privateKey);

  const header = {
    alg: options.algorithm,
    typ: "JOSE",
    ...(options.keyId ? { kid: options.keyId } : {})
  };
  const encodedHeader = b64urlEncode(utf8(JSON.stringify(header)));

  return (payload) => {
    const encodedPayload = b64urlEncode(utf8(JSON.stringify(payload)));
    const signature = signer(utf8(`${encodedHeader}.${encodedPayload}`));
    return `${encodedHeader}.${encodedPayload}.${b64urlEncode(signature)}`;
  };
}
