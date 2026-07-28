// SPDX-License-Identifier: Apache-2.0

import assert from "node:assert/strict";
import test from "node:test";
import { aggregate } from "@bna/probe-protocol";
import {
  RESPONSE_DEADLINE_MS,
  claimantStanding,
  contradictionHashOf,
  contradictionStatus,
  countsTowardScore,
  defectRate,
  deriveGrade,
  openQueue
} from "../src/contradiction.js";

/**
 * The clock is always supplied. Nothing in `contradiction.js` reads one, which
 * is what makes the 30-day timeout path testable rather than something that
 * can only be observed a month after a filing.
 */
const FILED_AT = "2026-06-01T00:00:00.000Z";
const T0 = Date.parse(FILED_AT);
const DAY = 86_400_000;

/**
 * @param {Partial<Record<string, any>>} [overrides]
 */
function filing(overrides = {}) {
  return {
    leafVersion: "1.0.0",
    type: "contradiction",
    leafHash: "sha256:" + "3a".repeat(32),
    claimant: "acme-probe-2026q3",
    class: "no_such_request",
    weight: "full",
    evidence: { statement: "No request bearing this nonce appears in our access log." },
    filedAt: FILED_AT,
    signature: "sig",
    ...overrides
  };
}

/**
 * @param {string} state
 * @param {string} decidedAt
 * @param {unknown} [against]
 */
function resolution(state, decidedAt, against = filing()) {
  return {
    leafVersion: "1.0.0",
    type: "resolution",
    contradictionHash: contradictionHashOf(against),
    state,
    decidedAt,
    reason: `resolved ${state}`,
    signature: null
  };
}

/* ============================================================
   The state machine
   ============================================================ */

test("a fresh full-weight filing is open, with a deadline 30 days out", () => {
  const status = contradictionStatus(filing(), [], T0 + DAY);
  assert.equal(status?.state, "open");
  assert.equal(status?.weight, "full");
  assert.equal(status?.deadline, new Date(T0 + RESPONSE_DEADLINE_MS).toISOString());
});

test("silence for 30 days resolves as upheld, not as still-open", () => {
  // §3: any other default makes stonewalling a winning strategy for the party
  // that controls the log.
  assert.equal(contradictionStatus(filing(), [], T0 + 29 * DAY)?.state, "open");
  assert.equal(contradictionStatus(filing(), [], T0 + 30 * DAY)?.state, "timeout");
  assert.equal(contradictionStatus(filing(), [], T0 + 400 * DAY)?.state, "timeout");

  // Exactly on the boundary, to the millisecond.
  assert.equal(contradictionStatus(filing(), [], T0 + RESPONSE_DEADLINE_MS - 1)?.state, "open");
  assert.equal(contradictionStatus(filing(), [], T0 + RESPONSE_DEADLINE_MS)?.state, "timeout");
});

test("an explicit resolution beats the deadline, in both directions", () => {
  const withdrawn = [resolution("withdrawn", new Date(T0 + 5 * DAY).toISOString())];
  assert.equal(contradictionStatus(filing(), withdrawn, T0 + 400 * DAY)?.state, "withdrawn");

  const upheld = [resolution("upheld", new Date(T0 + 5 * DAY).toISOString())];
  assert.equal(contradictionStatus(filing(), upheld, T0 + 6 * DAY)?.state, "upheld");
});

test("the earliest resolution wins; a later leaf cannot reopen a decision", () => {
  const leaves = [
    resolution("upheld", new Date(T0 + 10 * DAY).toISOString()),
    resolution("withdrawn", new Date(T0 + 2 * DAY).toISOString())
  ];
  assert.equal(contradictionStatus(filing(), leaves, T0 + 20 * DAY)?.state, "withdrawn");
});

test("an advisory filing never times out on its own", () => {
  const advisory = filing({ weight: "advisory", claimant: "tu-delft-observatory" });
  assert.equal(contradictionStatus(advisory, [], T0 + 400 * DAY)?.state, "open");
  assert.equal(contradictionStatus(advisory, [], T0 + 400 * DAY)?.deadline, null);
});

test("a malformed filing yields null rather than a state", () => {
  for (const bad of [
    null,
    undefined,
    {},
    "filing",
    filing({ type: "observation" }),
    filing({ filedAt: "not a date" }),
    filing({ class: "made_up_class" }),
    filing({ claimant: 42 }),
    filing({ leafHash: null })
  ]) {
    assert.equal(contradictionStatus(/** @type {any} */ (bad), [], T0), null);
  }
});

test("the rules refuse to run without an explicit clock", () => {
  // A default of Date.now() here would make the timeout path untestable and
  // would hide a missing clock behind plausible behaviour.
  assert.throws(() => contradictionStatus(filing(), [], /** @type {any} */ (undefined)), TypeError);
  assert.throws(() => deriveGrade({}, {}, /** @type {any} */ ("nonsense")), TypeError);
});

/* ============================================================
   Grades
   ============================================================ */

test("an open full-weight filing marks the leaf disputed", () => {
  const grade = deriveGrade({}, { contradictions: [filing()], receiptGrade: "attested" }, T0 + DAY);
  assert.equal(grade, "disputed");
});

test("an open advisory filing does not move the grade", () => {
  // Anyone may file. If that alone marked a leaf disputed, anyone could put any
  // leaf on the path to exclusion.
  const advisory = filing({ weight: "advisory", claimant: "someone-else" });
  assert.equal(deriveGrade({}, { contradictions: [advisory], receiptGrade: "attested" }, T0 + DAY), "attested");
  assert.equal(deriveGrade({}, { contradictions: [advisory], receiptGrade: "logged" }, T0 + DAY), "logged");
});

test("upheld and timeout both poison the leaf", () => {
  const upheld = [resolution("upheld", new Date(T0 + DAY).toISOString())];
  assert.equal(deriveGrade({}, { contradictions: [filing()], resolutions: upheld }, T0 + 2 * DAY), "poisoned");
  // No resolution at all, 30 days later.
  assert.equal(deriveGrade({}, { contradictions: [filing()] }, T0 + 31 * DAY), "poisoned");
});

test("a withdrawn filing leaves the grade where it started", () => {
  const withdrawn = [resolution("withdrawn", new Date(T0 + DAY).toISOString())];
  assert.equal(
    deriveGrade({}, { contradictions: [filing()], resolutions: withdrawn, receiptGrade: "attested" }, T0 + 2 * DAY),
    "attested"
  );
});

test("poisoned outranks both disputed and attested", () => {
  const second = filing({ claimant: "another", filedAt: new Date(T0 + DAY).toISOString() });
  const upheld = [resolution("upheld", new Date(T0 + 2 * DAY).toISOString())];

  const grade = deriveGrade(
    {},
    { contradictions: [filing(), second], resolutions: upheld, receiptGrade: "attested" },
    T0 + 3 * DAY
  );
  assert.equal(grade, "poisoned", "a countersigned leaf with an upheld contradiction must still be poisoned");
});

/* ============================================================
   Scoring integration — the counter-intuitive rule
   ============================================================ */

test("an open contradiction does not change a single derived number", () => {
  // If filing removed a leaf from scoring immediately, any vendor could delete
  // their own failures by filing spurious disputes and never following up.
  // Removal has to require adjudication.
  /** @type {{ outcome: "success" | "failure" | "not_attempted", ms: number }[]} */
  const leaves = [
    { outcome: "success", ms: 80 },
    { outcome: "failure", ms: 300 },
    { outcome: "success", ms: 90 },
    { outcome: "not_attempted", ms: 0 }
  ];

  const before = aggregate(leaves);

  const grades = leaves.map((_leaf, index) =>
    deriveGrade({}, { contradictions: index === 1 ? [filing()] : [] }, T0 + DAY)
  );
  assert.equal(grades[1], "disputed", "the failure should be disputed");

  const counted = leaves.filter((_leaf, index) => countsTowardScore(grades[index]));
  const after = aggregate(counted);

  assert.deepEqual(after, before, "an open contradiction moved the score");
  assert.equal(JSON.stringify(after), JSON.stringify(before));
  assert.equal(after.failure, 1, "the disputed failure is still counted");
});

test("an upheld contradiction removes the leaf from the arithmetic, and only then", () => {
  /** @type {{ outcome: "success" | "failure" | "not_attempted", ms: number }[]} */
  const leaves = [
    { outcome: "success", ms: 80 },
    { outcome: "failure", ms: 300 },
    { outcome: "success", ms: 90 }
  ];

  const upheld = [resolution("upheld", new Date(T0 + DAY).toISOString())];
  const grades = leaves.map((_leaf, index) =>
    deriveGrade({}, { contradictions: index === 1 ? [filing()] : [], resolutions: index === 1 ? upheld : [] }, T0 + 2 * DAY)
  );

  assert.equal(grades[1], "poisoned");
  const counted = leaves.filter((_leaf, index) => countsTowardScore(grades[index]));

  assert.equal(counted.length, 2, "the poisoned leaf is excluded");
  assert.equal(aggregate(counted).failure, 0);
  assert.equal(aggregate(counted).uptimePct, 100);
  // Excluded, not deleted: the leaf is still in the input.
  assert.equal(leaves.length, 3);
});

/* ============================================================
   Anti-abuse
   ============================================================ */

test("a claimant keeps full standing until they have a record", () => {
  const standing = claimantStanding([filing()], [], T0 + DAY);
  assert.equal(standing.standing, 1);
  assert.equal(standing.deprioritised, false);
});

test("a claimant whose filings are repeatedly withdrawn is deprioritised", () => {
  const filings = [];
  const resolutions = [];
  for (let index = 0; index < 6; index += 1) {
    const one = filing({ filedAt: new Date(T0 + index * DAY).toISOString() });
    filings.push(one);
    resolutions.push(resolution("withdrawn", new Date(T0 + (index + 1) * DAY).toISOString(), one));
  }

  const standing = claimantStanding(filings, resolutions, T0 + 10 * DAY);
  assert.equal(standing.resolved, 6);
  assert.equal(standing.withdrawn, 6);
  assert.equal(standing.standing, 0);
  assert.equal(standing.deprioritised, true);
});

test("a claimant who is usually right keeps standing", () => {
  const filings = [];
  const resolutions = [];
  for (let index = 0; index < 6; index += 1) {
    const one = filing({ filedAt: new Date(T0 + index * DAY).toISOString() });
    filings.push(one);
    resolutions.push(
      resolution(index === 0 ? "withdrawn" : "upheld", new Date(T0 + (index + 1) * DAY).toISOString(), one)
    );
  }
  const standing = claimantStanding(filings, resolutions, T0 + 10 * DAY);
  assert.ok(standing.standing > 0.8);
  assert.equal(standing.deprioritised, false);
});

/* ============================================================
   Defect rate and queue
   ============================================================ */

test("the defect rate is computed from leaves, per quarter", () => {
  const observations = Array.from({ length: 1_000_000 }, () => ({ requestedAt: FILED_AT }));
  const upheld = [resolution("upheld", new Date(T0 + DAY).toISOString())];

  const rows = defectRate({ observations, contradictions: [filing()], resolutions: upheld }, T0 + 2 * DAY);
  assert.equal(rows.length, 1);
  assert.equal(rows[0].quarter, "2026-Q2");
  assert.equal(rows[0].filed, 1);
  assert.equal(rows[0].upheld, 1);
  assert.equal(rows[0].observations, 1_000_000);
  assert.equal(rows[0].upheldPerMillion, 1);
});

test("timeouts count toward the published defect rate", () => {
  // A defect rate that excluded them would report only the errors BNA chose to
  // admit, which is the opposite of the point.
  const observations = Array.from({ length: 100 }, () => ({ requestedAt: FILED_AT }));
  const rows = defectRate({ observations, contradictions: [filing()] }, T0 + 31 * DAY);
  assert.equal(rows[0].timedOut, 1);
  assert.equal(rows[0].upheld, 0);
  assert.ok(/** @type {number} */ (rows[0].upheldPerMillion) > 0, "a timeout must show in the rate");
});

test("the open queue reports age and the alert threshold crossed", () => {
  const queue = openQueue([filing()], [], T0 + 8 * DAY);
  assert.equal(queue.length, 1);
  assert.equal(queue[0].ageDays, 8);
  assert.equal(queue[0].alertAt, 7);

  assert.equal(openQueue([filing()], [], T0 + 0.5 * DAY)[0].alertAt, null);
  assert.equal(openQueue([filing()], [], T0 + 22 * DAY)[0].alertAt, 21);
  assert.equal(openQueue([filing()], [], T0 + 29 * DAY)[0].alertAt, 28);
  // Past the deadline it is no longer open, so it leaves the queue.
  assert.equal(openQueue([filing()], [], T0 + 31 * DAY).length, 0);
});

/* ============================================================
   The public defect-rate page
   ============================================================ */

test("the defect-rate page is rendered from leaves, and discloses timeouts", async () => {
  const { renderDefectRatePage } = await import("../src/defect-page.js");
  const observations = Array.from({ length: 500_000 }, () => ({ requestedAt: FILED_AT }));

  const html = renderDefectRatePage(
    { observations, contradictions: [filing()], resolutions: [] },
    T0 + 31 * DAY
  );

  assert.match(html, /2026-Q2/);
  assert.match(html, /Timed out/);
  assert.match(html, /500,000/, "the denominator must be shown, not just the rate");
  assert.match(html, /2\.00/, "one timeout in 500k observations is 2 per million");
  assert.match(html, /errors\s+BNA chose to admit/, "the doctrine must be on the page");
});

test("an empty log renders an empty table, and says why it is empty", async () => {
  const { renderDefectRatePage } = await import("../src/defect-page.js");
  const html = renderDefectRatePage({}, T0);
  assert.match(html, /an empty table means an empty log/);
});

test("the page escapes claimant-supplied text", async () => {
  const { renderDefectRatePage } = await import("../src/defect-page.js");
  const hostile = filing({ claimant: "<script>alert(1)</script>" });
  const html = renderDefectRatePage({ observations: [], contradictions: [hostile] }, T0 + DAY);
  assert.doesNotMatch(html, /<script>alert/);
});
