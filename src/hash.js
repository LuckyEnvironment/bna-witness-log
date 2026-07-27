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
