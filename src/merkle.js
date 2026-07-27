// SPDX-License-Identifier: Apache-2.0

import { canonicalize } from "./canonicalize.js";
import { sha256, sha256Prefixed, utf8 } from "./hash.js";

/**
 * RFC 6962 §2.1, unmodified.
 *
 *   leafHash = SHA-256(0x00 || JCS(leaf))
 *   nodeHash = SHA-256(0x01 || left || right)
 *
 * The domain-separating prefixes are the whole point: without them a leaf
 * could be presented as an interior node and a second-preimage attack becomes
 * trivial. They are also why an existing CT verifier — Trillian, Sigsum,
 * certificate-transparency-go — checks a BNA proof with the leaf bytes swapped
 * and nothing else changed. A verifier BNA wrote is a verifier BNA could have
 * broken; the construction is chosen so nobody has to use ours.
 */

const HASH_BYTES = 32;

/**
 * @param {unknown} value
 * @returns {value is Uint8Array}
 */
function isHash(value) {
  return value instanceof Uint8Array && value.length === HASH_BYTES;
}

/**
 * @param {unknown} value
 * @returns {value is number}
 */
function isIndex(value) {
  return typeof value === "number" && Number.isSafeInteger(value) && value >= 0;
}

/**
 * @param {Uint8Array} a
 * @param {Uint8Array} b
 * @returns {boolean}
 */
function equal(a, b) {
  if (a.length !== b.length) return false;
  for (let index = 0; index < a.length; index += 1) {
    if (a[index] !== b[index]) return false;
  }
  return true;
}

/**
 * The largest power of two strictly less than `n`. Defined for n > 1.
 *
 * @param {number} n
 * @returns {number}
 */
function splitPoint(n) {
  let k = 1;
  while (k * 2 < n) k *= 2;
  return k;
}

/**
 * @param {number} value
 * @returns {boolean}
 */
function isPowerOfTwo(value) {
  return value > 0 && (value & (value - 1)) === 0;
}

/**
 * Hash one leaf: SHA-256(0x00 || JCS(leaf)).
 *
 * Throws if the leaf has no canonical JSON form — see `canonicalize`. This is
 * a builder, not a verifier: unserialisable input is a caller bug, and a leaf
 * whose bytes nobody can reproduce must never reach the log.
 *
 * @param {unknown} leaf
 * @returns {Promise<Uint8Array>}
 */
export function leafHash(leaf) {
  return sha256Prefixed(0x00, [utf8(canonicalize(leaf))]);
}

/**
 * Hash an interior node: SHA-256(0x01 || left || right).
 *
 * @param {Uint8Array} left
 * @param {Uint8Array} right
 * @returns {Promise<Uint8Array>}
 */
export function nodeHash(left, right) {
  return sha256Prefixed(0x01, [left, right]);
}

/**
 * MTH over `hashes[start, end)`, by index rather than by slicing, so a tree of
 * n leaves allocates n-1 node buffers and no intermediate arrays.
 *
 * @param {Uint8Array[]} hashes
 * @param {number} start
 * @param {number} end
 * @returns {Promise<Uint8Array>}
 */
async function rootOf(hashes, start, end) {
  const size = end - start;
  if (size === 1) return hashes[start];

  const k = splitPoint(size);
  const [left, right] = await Promise.all([
    rootOf(hashes, start, start + k),
    rootOf(hashes, start + k, end)
  ]);
  return nodeHash(left, right);
}

/**
 * The Merkle tree hash of a list of leaf hashes.
 *
 * The empty tree is SHA-256 of the empty string, per RFC 6962 §2.1.
 *
 * @param {Uint8Array[]} leafHashes
 * @returns {Promise<Uint8Array>}
 */
export async function merkleRoot(leafHashes) {
  if (!Array.isArray(leafHashes)) throw new TypeError("leafHashes must be an array");
  if (leafHashes.length === 0) return sha256(new Uint8Array(0));
  for (const hash of leafHashes) {
    if (!isHash(hash)) throw new TypeError("every leaf hash must be 32 bytes");
  }
  return rootOf(leafHashes, 0, leafHashes.length);
}

/**
 * PATH(m, D[n]) — the audit path for the leaf at `index`, RFC 6962 §2.1.1.
 *
 * @param {number} index
 * @param {Uint8Array[]} leafHashes
 * @returns {Promise<Uint8Array[]>}
 */
export async function inclusionProof(index, leafHashes) {
  if (!Array.isArray(leafHashes)) throw new TypeError("leafHashes must be an array");
  if (!isIndex(index) || index >= leafHashes.length) {
    throw new RangeError("index is outside the tree");
  }
  for (const hash of leafHashes) {
    if (!isHash(hash)) throw new TypeError("every leaf hash must be 32 bytes");
  }

  /** @type {Uint8Array[]} */
  const path = [];

  /**
   * @param {number} m
   * @param {number} start
   * @param {number} end
   * @returns {Promise<void>}
   */
  async function walk(m, start, end) {
    const size = end - start;
    if (size === 1) return;

    const k = splitPoint(size);
    if (m < k) {
      await walk(m, start, start + k);
      path.push(await rootOf(leafHashes, start + k, end));
    } else {
      await walk(m - k, start + k, end);
      path.push(await rootOf(leafHashes, start, start + k));
    }
  }

  await walk(index, 0, leafHashes.length);
  return path;
}

/**
 * Verify an inclusion proof, RFC 6962 §2.1.1's verification algorithm.
 *
 * Returns `false` for every malformed or hostile input rather than throwing:
 * this is the function a sceptic runs against bytes BNA handed them, so its
 * contract has to hold for bytes chosen by someone trying to break it.
 *
 * @param {Uint8Array} hash the leaf hash being proved
 * @param {number} index
 * @param {number} treeSize
 * @param {Uint8Array[]} proof
 * @param {Uint8Array} root
 * @returns {Promise<boolean>}
 */
export async function verifyInclusion(hash, index, treeSize, proof, root) {
  try {
    if (!isHash(hash) || !isHash(root)) return false;
    if (!isIndex(index) || !isIndex(treeSize)) return false;
    if (treeSize === 0 || index >= treeSize) return false;
    if (!Array.isArray(proof) || !proof.every(isHash)) return false;

    let fn = index;
    let sn = treeSize - 1;
    let r = hash;

    for (const p of proof) {
      if (sn === 0) return false;

      if ((fn & 1) === 1 || fn === sn) {
        r = await nodeHash(p, r);
        while ((fn & 1) === 0 && fn !== 0) {
          fn >>>= 1;
          sn >>>= 1;
        }
      } else {
        r = await nodeHash(r, p);
      }

      fn >>>= 1;
      sn >>>= 1;
    }

    return sn === 0 && equal(r, root);
  } catch {
    return false;
  }
}

/**
 * PROOF(m, D[n]) — consistency between the tree of size `oldSize` and the tree
 * described by `leafHashes`, RFC 6962 §2.1.2.
 *
 * @param {number} oldSize
 * @param {Uint8Array[]} leafHashes
 * @returns {Promise<Uint8Array[]>}
 */
export async function consistencyProof(oldSize, leafHashes) {
  if (!Array.isArray(leafHashes)) throw new TypeError("leafHashes must be an array");
  if (!isIndex(oldSize) || oldSize === 0 || oldSize > leafHashes.length) {
    throw new RangeError("oldSize is outside the tree");
  }
  for (const hash of leafHashes) {
    if (!isHash(hash)) throw new TypeError("every leaf hash must be 32 bytes");
  }

  /** @type {Uint8Array[]} */
  const path = [];

  /**
   * SUBPROOF(m, D[start,end), b)
   *
   * @param {number} m
   * @param {number} start
   * @param {number} end
   * @param {boolean} b
   * @returns {Promise<void>}
   */
  async function subproof(m, start, end, b) {
    const size = end - start;

    // SUBPROOF(m, D[m], true) = {}; SUBPROOF(m, D[m], false) = {MTH(D[m])}
    if (m === size) {
      if (!b) path.push(await rootOf(leafHashes, start, end));
      return;
    }

    const k = splitPoint(size);
    if (m <= k) {
      await subproof(m, start, start + k, b);
      path.push(await rootOf(leafHashes, start + k, end));
    } else {
      await subproof(m - k, start + k, end, false);
      path.push(await rootOf(leafHashes, start, start + k));
    }
  }

  await subproof(oldSize, 0, leafHashes.length, true);
  return path;
}

/**
 * Verify a consistency proof, RFC 6962 §2.1.2's verification algorithm.
 *
 * This is the function that makes deletion and silent revision detectable: an
 * operator who rewrites history cannot produce a proof that an old root they
 * already published is a prefix of the new one. Returns `false` on any
 * malformed input rather than throwing.
 *
 * @param {number} oldSize
 * @param {Uint8Array} oldRoot
 * @param {number} newSize
 * @param {Uint8Array} newRoot
 * @param {Uint8Array[]} proof
 * @returns {Promise<boolean>}
 */
export async function verifyConsistency(oldSize, oldRoot, newSize, newRoot, proof) {
  try {
    if (!isHash(oldRoot) || !isHash(newRoot)) return false;
    if (!isIndex(oldSize) || !isIndex(newSize)) return false;
    if (!Array.isArray(proof) || !proof.every(isHash)) return false;
    if (oldSize === 0 || oldSize > newSize) return false;

    // A tree is consistent with itself, and the proof for that carries no
    // nodes. Anything else offered alongside equal sizes is not a proof.
    if (oldSize === newSize) return proof.length === 0 && equal(oldRoot, newRoot);

    // Step 1: a proof for a tree whose size is a power of two omits the old
    // root, because the verifier already holds it.
    const path = isPowerOfTwo(oldSize) ? [oldRoot, ...proof] : proof;
    if (path.length === 0) return false;

    let fn = oldSize - 1;
    let sn = newSize - 1;
    while ((fn & 1) === 1) {
      fn >>>= 1;
      sn >>>= 1;
    }

    let fr = path[0];
    let sr = path[0];

    for (let index = 1; index < path.length; index += 1) {
      const c = path[index];
      if (sn === 0) return false;

      if ((fn & 1) === 1 || fn === sn) {
        fr = await nodeHash(c, fr);
        sr = await nodeHash(c, sr);
        while ((fn & 1) === 0 && fn !== 0) {
          fn >>>= 1;
          sn >>>= 1;
        }
      } else {
        sr = await nodeHash(sr, c);
      }

      fn >>>= 1;
      sn >>>= 1;
    }

    return sn === 0 && equal(fr, oldRoot) && equal(sr, newRoot);
  } catch {
    return false;
  }
}
