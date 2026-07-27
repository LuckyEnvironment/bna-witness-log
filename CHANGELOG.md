# Changelog

All notable changes to this project are documented here.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- **RFC 6962 Merkle construction** — `leafHash`, `merkleRoot`, `inclusionProof`,
  `verifyInclusion`, `consistencyProof`, `verifyConsistency`. Unmodified, so
  that any existing Certificate Transparency verifier checks a BNA proof with
  the leaf bytes swapped and nothing else. A verifier BNA wrote is a verifier
  BNA could have broken; the construction is chosen so nobody has to use ours.

  Checked against the published reference roots for tree sizes 1 through 8,
  committed as a fixture. Also exhaustive: every leaf of every tree size up to
  64 (2080 inclusion cases), and every `oldSize < newSize` pair in the same
  range (2080 consistency cases).

- **RFC 8785 canonicalization** — written out rather than approximated with
  `JSON.stringify` and sorted keys. The two disagree on keys outside the Basic
  Multilingual Plane, because `Array.prototype.sort` orders by UTF-16 code unit
  and the RFC orders by code point. Two honest implementations that disagree
  there compute different leaf hashes for the same leaf, every proof fails, and
  the log looks tampered with when nothing was tampered with. Number
  serialisation carries the same hazard. Tested against the RFC's own vectors.

- **One crypto adapter**, `node:crypto` in Node and WebCrypto in the browser,
  selected by feature detection before any import so a bundler never sees a
  live `node:` specifier. A test removes `process` from a child process and
  checks the package still hashes correctly through WebCrypto alone.

- **Published schemas** for the observation leaf, the contradiction leaf, the
  signed tree head and the score bundle. Declared as objects in `src/schemas.js`
  so a browser can import them, generated into `schemas/*.json` so a third party
  can read them without running our code, with a drift test failing if the two
  diverge.

### Notes on two decisions that are not obvious

- **The hashing API is asynchronous.** WebCrypto has no synchronous digest. The
  alternative was to ship a hand-written SHA-256 so the calls could stay
  synchronous, which would put the most security-critical line in a
  transparency log into unreviewed code we wrote. The asynchrony is the cost of
  using the platform's audited primitive, and it is worth paying.

- **Evidence grades are not part of the leaf.** A grade changes over a leaf's
  life, and anything inside the leaf is inside the hash — so a grade in the leaf
  would change the leaf hash on every regrade, breaking every inclusion proof
  already issued for it and making a routine operation indistinguishable from
  tampering. Grades travel beside the leaf in the score bundle. A test asserts
  the leaf schema has no `grade` member, because this is exactly the kind of
  thing a well-meaning change puts back.

### Not in this release

Tree-head signing and verification, receipt verification, contradiction filing,
the hosted log service, and federation. `signature` fields are carried and not
checked. The README states what the construction does and does not prove, in
more detail than is comfortable, because a verifier that overstated its
guarantees would be worse than no verifier — it would be trusted.
