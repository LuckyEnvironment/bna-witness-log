# @bna/witness-log

The Merkle log construction behind BNA's transparency log: RFC 6962 hashing, RFC 8785 canonical JSON, and offline proof verification.

BNA measures other people's agents and publishes numbers about them. This package exists so that you do not have to take BNA's word for those numbers — you can check that a measurement was committed to an append-only log *before* it affected a score, and that the log has not been edited since.

- **[`src/`](src/)** — the construction and the verifiers, small enough to read in one sitting
- **[`schemas/`](schemas/)** — the versioned JSON Schemas for the observation leaf, the contradiction leaf, the signed tree head and the score bundle
- **[`test/fixtures/rfc6962-vectors.json`](test/fixtures/rfc6962-vectors.json)** — the published Certificate Transparency reference vectors

## Install

```sh
npm install @bna/witness-log
```

Zero runtime dependencies. Runs unmodified in Node and in a browser.

## What this proves, and what it does not

This is the important section, so it comes before the API.

**What a valid set of proofs establishes:**

- An observation was in the log at the tree size the log published. Change any leaf and the root changes; a held tree head detects it.
- The log has only ever been appended to. Delete or rewrite an entry and no consistency proof against any earlier tree head can be produced.
- A published score follows from the leaves it claims to follow from — the arithmetic is re-derivable from public inputs rather than asserted.

**What none of it establishes:**

- **That the observation happened.** A log proves BNA committed to a measurement early and has not edited it since. It does not prove BNA ever sent the request. A fabricated observation, committed honestly and never altered, produces a perfectly valid set of proofs.

  This is not a gap to be closed by better hashing. It is closed from the other side: the probe sends a random nonce in a `BNA-Probe-Nonce` header, so the *target* holds an independent record of the same event. A vendor who finds a logged observation with no matching request in their own access log can prove the measurement never happened. That is `bna reconcile`, and it ships in M3.

- **That a failure was real.** A failure cannot be attested by the party that failed — if the endpoint was down there is no receipt, and there never can be. Every `failure` leaf is BNA-asserted only, which is precisely the direction a dishonest rater would want to lie in. The mitigations (multi-vantage corroboration, published egress ranges, adjacent-leaf coherence, and ultimately federation) are described in `SURFACE-05-witness.md` §5. None of them is complete.

- **That the tree head is authentic.** Signature verification over tree heads is not in this package at this milestone. `signature` is carried and not checked.

- **That everyone was shown the same log.** A log can in principle present one tree to one auditor and a different tree to everyone else. Detecting that needs tree-head gossip and independent witnesses (M4). Consistency proofs alone do not catch it.

A verifier that overstated any of the above would be worse than no verifier, because it would be trusted.

## The construction

RFC 6962 §2.1, unmodified:

```
leafHash = SHA-256(0x00 || JCS(leaf))     // RFC 8785 canonical JSON
nodeHash = SHA-256(0x01 || left || right)
```

Reusing Certificate Transparency's exact hashing is not aesthetic. It means an existing CT verifier — `certificate-transparency-go`, Trillian, the Sigsum tooling — checks a BNA proof with the leaf bytes swapped and nothing else changed. You do not have to trust a verifier BNA wrote, and you should not want to: *a verifier BNA wrote is a verifier BNA could have broken.*

The construction is checked against the published reference roots for tree sizes 1 through 8 in the test suite. Those vectors are not ours to adjust — if the implementation disagrees with them, the implementation is wrong.

## API

Everything that hashes is `async`. WebCrypto has no synchronous digest, and the alternative — shipping our own SHA-256 so the calls could stay synchronous — would put the most security-critical line in a transparency log into unreviewed code we wrote.

```js
import {
  canonicalize,
  leafHash,
  merkleRoot,
  inclusionProof,
  verifyInclusion,
  consistencyProof,
  verifyConsistency
} from "@bna/witness-log";

const hashes = await Promise.all(leaves.map(leafHash));
const root = await merkleRoot(hashes);

const proof = await inclusionProof(3, hashes);
await verifyInclusion(hashes[3], 3, hashes.length, proof, root); // true
```

| Function | Returns |
|---|---|
| `canonicalize(value)` | RFC 8785 canonical JSON string. Synchronous. |
| `leafHash(leaf)` | `Uint8Array` — `SHA-256(0x00 \|\| JCS(leaf))` |
| `merkleRoot(leafHashes)` | `Uint8Array` — the tree hash |
| `inclusionProof(index, leafHashes)` | `Uint8Array[]` — the audit path |
| `verifyInclusion(hash, index, treeSize, proof, root)` | `boolean` |
| `consistencyProof(oldSize, leafHashes)` | `Uint8Array[]` |
| `verifyConsistency(oldSize, oldRoot, newSize, newRoot, proof)` | `boolean` |

Also exported: `OBSERVATION_LEAF_SCHEMA`, `CONTRADICTION_LEAF_SCHEMA`, `RESOLUTION_LEAF_SCHEMA`, `STH_SCHEMA`, `SCORE_BUNDLE_SCHEMA`, `SCHEMAS`, `LEAF_VERSION`.

Receipts (M2): `verifyReceipt`, `gradeLeaf`, `signCompactJws`, `verifyCompactJws`, `prepareCompactJwsSigner`.

Contradictions (M3): `contradictionStatus`, `deriveGrade`, `countsTowardScore`, `claimantStanding`, `defectRate`, `openQueue`, `renderDefectRatePage`. Every one takes an explicit `now` and reads no clock — that is what makes the 30-day timeout path testable rather than observable only a month after a filing.

### Builders throw, verifiers do not

The two halves of this package have deliberately different contracts.

**Builders** — `canonicalize`, `leafHash`, `merkleRoot`, `inclusionProof`, `consistencyProof` — throw on input they cannot represent. They run on BNA's side, on data BNA controls, and a leaf whose bytes nobody can reproduce must never be constructed in the first place.

**Verifiers** — `verifyInclusion`, `verifyConsistency` — never throw. They run on a sceptic's machine, against bytes BNA handed them, so their contract has to hold for input chosen by someone trying to break them. Malformed hashes, hostile indices, proofs of the wrong length, truncated digests, `__proto__` keys: all return `false`.

## Why RFC 8785 and not `JSON.stringify` with sorted keys

Because the two disagree, and the disagreement is silent.

`Array.prototype.sort` orders strings by UTF-16 code unit. RFC 8785 orders object keys by **code point**. For a key outside the Basic Multilingual Plane — an emoji, say — these differ: `U+1F600` begins with the surrogate `\uD83D`, which is numerically below `U+FB33`, so a naive sort places it first while the canonical order places it last.

Two honest implementations that disagree here compute different leaf hashes for the same leaf. Every inclusion proof fails, and the log looks tampered with when nothing was tampered with. Number serialisation has the same hazard in a different place.

So the canonicalizer is written out and tested against the RFC's own vectors, rather than approximated.

## Leaf grades are not in the leaf

An evidence grade — `attested`, `logged`, `disputed`, `poisoned` — changes over a leaf's life. Anything inside the leaf is inside the hash. If a grade lived in the leaf, an honest regrade would change the leaf hash and break every inclusion proof ever issued for it, making a routine operation indistinguishable from tampering.

Grades therefore travel *alongside* leaves, in the score bundle. A test asserts the observation leaf schema has no `grade` member, because this is the kind of thing a well-meaning change reintroduces.

## Verifying a published score

The four steps, all offline once the bundle is fetched:

1. Every leaf has a valid inclusion proof against the bundle's tree head.
2. That tree head is consistent with one you recorded independently, earlier.
3. Re-running the probe protocol's §2.3 arithmetic over the leaves reproduces the claimed figures exactly.
4. No `poisoned` leaf contributed to the score. Poisoned leaves are *disclosed* in the bundle and excluded from the arithmetic — excluded, not deleted, so a reader can see BNA's overturned measurements rather than having them quietly removed.

Shipped as one command in `@bna/cli`:

```sh
bna audit-score agt_7c1f --period 2026-06 --against ./sth-i-saved-in-june.json
```

Step 2 is the one that carries the weight, and it only means something if the tree head you compare against is one **you held before BNA knew you would ask**. Running without `--against` is reported as a step that proved nothing, not as a step that passed.

## Testing

```sh
npm run check      # lint, typecheck, test
```

The suite includes the RFC 6962 reference roots for sizes 1–8, exhaustive inclusion proofs for every leaf of every tree size up to 64 (2080 cases), exhaustive consistency proofs over every `oldSize < newSize` pair in the same range, tamper detection, the RFC 8785 vectors, and a hostile-input battery against both verifiers.

There is also a test that removes `process` from the global scope in a child process and checks that the package still computes a correct hash using WebCrypto alone — because "runs in a browser" is a claim that rots the moment someone adds a convenient import.

## Licence

Apache-2.0.
