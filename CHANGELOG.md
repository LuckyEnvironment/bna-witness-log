# Changelog

All notable changes to this project are documented here.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added — M3, contradictions

- **`src/contradiction.js`** — the resolution state machine, as pure functions
  of leaves and an explicit `now`. `contradictionStatus`, `deriveGrade`,
  `countsTowardScore`, `claimantStanding`, `defectRate`, `openQueue`.

  Nothing here reads a clock. The 30-day deadline is *evaluated*, never counted
  down, so the timeout path is exhaustively testable rather than observable
  only a month after a filing — and so that no timer can fire unattended. §7
  says not to ship the timer without alerting, and an unmonitored auto-uphold
  would eventually poison an honest leaf because nobody read an email. The
  rules ship; the runner does not.

- **A `resolution` leaf type and `weight` on contradictions.** Every transition
  is itself a leaf in the same tree, so a decision inherits the tamper-evidence
  of the thing it decides.

- **`renderDefectRatePage`** — §6's public page, rendered from log leaves. The
  numbers cannot be edited without editing the log, and the log cannot be
  edited without breaking every consistency proof against it. Timeouts count as
  upheld in the published rate: excluding them would report only the errors BNA
  chose to admit.

### Two rules that look wrong and are not

- **An open contradiction does not change any number.** Only adjudication
  removes a leaf. If filing were enough, any vendor could delete their own
  failures by filing spurious disputes and never following up. A test asserts
  the derived figures are unchanged while a contradiction is open.

- **An advisory filing cannot mark a leaf `disputed`.** Anyone may file, and
  every filing is logged — but `disputed` is a state on the path to exclusion,
  and letting a passer-by put a leaf on that path is the abuse §5 exists to
  prevent. Only a filing signed by the accused agent's own card key carries
  full weight, and only full weight starts the clock.

### Added — M2, countersigning

- **`verifyReceipt(leaf, jwk, options)`** — verifies the observed party's
  countersignature over a probe. The rules run in order, and the order is the
  point: the signature is checked first, then the nonce. A valid signature over
  a *different* nonce is a replay of some earlier probe, not an attestation of
  this one, so it fails however good the signature is. A verifier that stopped
  at "the signature verified" would accept it.

  A status disagreement is explicitly **not** a verification failure. If BNA
  logged 503 and the vendor signed 200, exactly one of them is wrong, and
  discarding the receipt would destroy the only evidence that makes it visible.
  It returns `valid: true, statusAgrees: false`.

  Never throws. It runs against a header value supplied by the party being
  measured — the one party with a motive to feed it something malformed.

- **`gradeLeaf(leaf, jwk)`** → `attested` | `logged`, and a property test that
  computes scores over randomised leaf sets, strips every receipt, and fails if
  a single derived number moves. Plus a structural check that `aggregate()` does
  not so much as mention a receipt or a grade. A missing receipt is absence of
  evidence, not evidence of absence; if someone later adds an "attested bonus",
  those tests go red before it ships.

- **One JWS implementation**, in `src/jws.js`, in both serialisations. Receipts
  use the **attached** form: the payload has to travel with the signature
  because BNA cannot reconstruct it — `observedAt` is the vendor's clock and
  `status` is the vendor's view, which is the field most worth disagreeing
  about. `bna probe --sign` keeps the detached form and now calls this module
  rather than its own copy.

  `alg` is checked against the supported set at parse time, before any key is
  consulted, so `alg: none`, HS256 confusion and algorithm substitution all die
  before reaching a verifier.

- `prepareCompactJwsSigner`, which parses a key once and returns a synchronous
  signer. Servers need this: a receipt carries the status code, which is not
  known until headers are about to flush and where there is nowhere to await.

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
