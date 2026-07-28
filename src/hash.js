// SPDX-License-Identifier: Apache-2.0

/**
 * The one place this package computes SHA-256.
 *
 * Node and the browser are served by different primitives — `node:crypto` and
 * WebCrypto — and this adapter is the only file that knows which is present.
 *
 * **Why the public API is asynchronous.** WebCrypto has no synchronous digest;
 * `crypto.subtle.digest` returns a promise and there is no variant that does
 * not. Since the package must run unmodified in a browser and must use the
 * platform's audited primitive rather than a bundled SHA-256 of our own, every
 * hashing function is async. The alternative — shipping a hand-written
 * SHA-256 so the calls could stay synchronous — would mean the most
 * security-critical line in a transparency log was code we wrote and nobody
 * has reviewed, which is precisely the trade this project exists to refuse.
 */

/** @typedef {(bytes: Uint8Array) => Uint8Array | Promise<Uint8Array>} DigestFunction */

/** @type {DigestFunction | null} */
let digest = null;

/** @type {Promise<DigestFunction> | null} */
let pending = null;

/**
 * Resolve the platform digest once, then reuse it.
 *
 * The Node branch is selected by inspecting `process.versions.node` *before*
 * importing anything, so a bundler targeting the browser never sees a live
 * `node:crypto` import to resolve or shim.
 *
 * @returns {Promise<DigestFunction>}
 */
function resolveDigest() {
  if (digest) return Promise.resolve(digest);
  if (pending) return pending;

  const isNode = typeof globalThis.process?.versions?.node === "string";

  pending = (async () => {
    if (isNode) {
      const { createHash } = await import("node:crypto");
      digest = (bytes) => new Uint8Array(createHash("sha256").update(bytes).digest());
      return digest;
    }

    const subtle = globalThis.crypto?.subtle;
    if (!subtle) {
      throw new Error("no SHA-256 implementation: needs node:crypto or WebCrypto");
    }
    // The cast is a type-level concern only: `Uint8Array` is a `BufferSource`
    // at runtime, but its declared buffer is `ArrayBufferLike`, which TypeScript
    // will not narrow to the `ArrayBuffer` WebCrypto's signature names.
    digest = async (bytes) =>
      new Uint8Array(
        await subtle.digest("SHA-256", /** @type {BufferSource} */ (/** @type {unknown} */ (bytes)))
      );
    return digest;
  })();

  return pending;
}

/**
 * SHA-256 over raw bytes.
 *
 * @param {Uint8Array} bytes
 * @returns {Promise<Uint8Array>} 32 bytes
 */
export async function sha256(bytes) {
  const compute = await resolveDigest();
  return compute(bytes);
}

/**
 * SHA-256 over a one-byte prefix followed by each part, without concatenating
 * first. RFC 6962 hashes are always `prefix || …`, and building the joined
 * buffer here rather than at every call site keeps the tree functions
 * allocation-light: one buffer per node instead of two.
 *
 * @param {number} prefix `0x00` for a leaf, `0x01` for an interior node
 * @param {Uint8Array[]} parts
 * @returns {Promise<Uint8Array>}
 */
export async function sha256Prefixed(prefix, parts) {
  let length = 1;
  for (const part of parts) length += part.length;

  const buffer = new Uint8Array(length);
  buffer[0] = prefix;
  let offset = 1;
  for (const part of parts) {
    buffer.set(part, offset);
    offset += part.length;
  }

  return sha256(buffer);
}

const encoder = new TextEncoder();

/**
 * @param {string} value
 * @returns {Uint8Array}
 */
export function utf8(value) {
  return encoder.encode(value);
}

/* ============================================================
   Signature verification and signing
   ============================================================ */

/**
 * The two algorithms BNA uses, mapped onto each platform's naming.
 *
 * Nothing else is accepted, anywhere. An `alg` this table does not contain is
 * refused before a key is even looked at, which is what closes the `alg: none`
 * and algorithm-substitution family of attacks: there is no code path in which
 * an attacker-supplied algorithm name selects the verification primitive.
 */
const ALGORITHMS = Object.freeze({
  EdDSA: Object.freeze({
    nodeDigest: null, // Ed25519 signs the message directly
    webImport: Object.freeze({ name: "Ed25519" }),
    webVerify: Object.freeze({ name: "Ed25519" }),
    kty: "OKP"
  }),
  RS256: Object.freeze({
    nodeDigest: "RSA-SHA256",
    webImport: Object.freeze({ name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" }),
    webVerify: Object.freeze({ name: "RSASSA-PKCS1-v1_5" }),
    kty: "RSA"
  })
});

/**
 * @param {string} algorithm
 * @returns {boolean}
 */
export function isSupportedAlgorithm(algorithm) {
  return Object.prototype.hasOwnProperty.call(ALGORITHMS, algorithm);
}

/**
 * Verify a raw signature over raw bytes.
 *
 * Returns `false` rather than throwing for every failure mode — wrong key
 * type, malformed JWK, unsupported algorithm, corrupt signature. Callers are
 * verifiers, and a verifier that throws lets an attacker crash its caller
 * instead of receiving a verdict.
 *
 * @param {string} algorithm `EdDSA` or `RS256`
 * @param {Record<string, unknown>} jwk public key
 * @param {Uint8Array} data
 * @param {Uint8Array} signature
 * @returns {Promise<boolean>}
 */
export async function verifySignature(algorithm, jwk, data, signature) {
  try {
    if (!isSupportedAlgorithm(algorithm)) return false;
    const spec = ALGORITHMS[/** @type {keyof typeof ALGORITHMS} */ (algorithm)];

    // The key's own type must match the algorithm. Without this an RSA key
    // could be offered for an EdDSA header, or vice versa, and the platform
    // would be asked to make sense of the mismatch.
    if (typeof jwk !== "object" || jwk === null || jwk.kty !== spec.kty) return false;

    if (typeof globalThis.process?.versions?.node === "string") {
      const { createPublicKey, verify } = await import("node:crypto");
      const key = createPublicKey({ key: /** @type {any} */ (jwk), format: "jwk" });
      return verify(spec.nodeDigest, data, key, signature);
    }

    const subtle = globalThis.crypto?.subtle;
    if (!subtle) return false;
    const key = await subtle.importKey("jwk", /** @type {any} */ (jwk), spec.webImport, false, [
      "verify"
    ]);
    return subtle.verify(
      spec.webVerify,
      key,
      /** @type {BufferSource} */ (/** @type {unknown} */ (signature)),
      /** @type {BufferSource} */ (/** @type {unknown} */ (data))
    );
  } catch {
    return false;
  }
}

/**
 * Sign raw bytes. Node only: signing happens on BNA's probe fleet and inside a
 * vendor's server, never in a browser, so there is no WebCrypto path to keep
 * warm and no private key handling to get wrong in one.
 *
 * Unlike the verifier this throws, because it is a builder: a caller that
 * cannot sign has a configuration bug, and silently emitting nothing would put
 * an unsigned receipt on the wire.
 *
 * @param {string} algorithm
 * @param {unknown} privateKey PEM string or a private JWK
 * @param {Uint8Array} data
 * @returns {Promise<Uint8Array>}
 */
export async function signData(algorithm, privateKey, data) {
  if (!isSupportedAlgorithm(algorithm)) {
    throw new Error(`unsupported algorithm: ${algorithm}`);
  }
  if (typeof globalThis.process?.versions?.node !== "string") {
    throw new Error("signing requires Node; it is not available in a browser build");
  }
  const spec = ALGORITHMS[/** @type {keyof typeof ALGORITHMS} */ (algorithm)];
  const { createPrivateKey, sign } = await import("node:crypto");
  const key =
    typeof privateKey === "string"
      ? createPrivateKey(privateKey)
      : createPrivateKey({ key: /** @type {any} */ (privateKey), format: "jwk" });
  return new Uint8Array(sign(spec.nodeDigest, data, key));
}

/**
 * Prepare a synchronous signer.
 *
 * Signing on a server happens inside the response path, where the status code
 * is not known until headers are about to flush and there is nowhere to await.
 * So the platform import and the key parsing happen once, at start-up, and the
 * per-request call is synchronous.
 *
 * Parsing the key once is also what keeps the latency contribution flat: every
 * request pays the same signature cost and none of them pays for key parsing.
 *
 * @param {string} algorithm
 * @param {unknown} privateKey PEM string or a private JWK
 * @returns {Promise<(data: Uint8Array) => Uint8Array>}
 */
export async function prepareSigner(algorithm, privateKey) {
  if (!isSupportedAlgorithm(algorithm)) {
    throw new Error(`unsupported algorithm: ${algorithm}`);
  }
  if (typeof globalThis.process?.versions?.node !== "string") {
    throw new Error("signing requires Node; it is not available in a browser build");
  }
  const spec = ALGORITHMS[/** @type {keyof typeof ALGORITHMS} */ (algorithm)];
  const { createPrivateKey, sign } = await import("node:crypto");
  const key =
    typeof privateKey === "string"
      ? createPrivateKey(privateKey)
      : createPrivateKey({ key: /** @type {any} */ (privateKey), format: "jwk" });

  return (data) => new Uint8Array(sign(spec.nodeDigest, data, key));
}
