// SPDX-License-Identifier: Apache-2.0

/**
 * Contradictions — SURFACE-05 §5, the part that makes BNA falsifiable.
 *
 * A vendor who finds a published observation with no matching request in their
 * own access log can prove BNA published a measurement it did not make. This
 * file is the rule set that decides what happens next.
 *
 * Everything here is a pure function of leaves and an explicit `now`. There is
 * no clock, no timer, no storage and no network: the 30-day deadline is
 * evaluated, never counted down. That is deliberate. §7 says not to ship the
 * timer without alerting, and an unmonitored auto-uphold would eventually
 * poison an honest leaf because nobody read an email. Drawing the boundary
 * here means the rules can be tested exhaustively — including the timeout path
 * with a mocked clock — before anything is allowed to run them unattended.
 *
 * Nothing is ever deleted. A contradiction is a typed leaf in the same tree as
 * the observation it accuses, so it inherits that tree's tamper-evidence:
 * dropping it rewrites the tree and breaks every consistency proof against it.
 * An upheld contradiction excludes a leaf from scoring and leaves it in the log
 * forever, which is the same doctrine as excluding rather than deleting a bad
 * score.
 */

/** The deadline is 30 days. It is not configurable, and §3 says why. */
export const RESPONSE_DEADLINE_MS = 30 * 24 * 60 * 60 * 1000;

/** Contradiction classes a claimant can file. */
export const CONTRADICTION_CLASSES = Object.freeze([
  "no_such_request",
  "status_mismatch",
  "timing_mismatch",
  "receipt_forged"
]);

/**
 * Filing weights.
 *
 * `full` is a filing signed by the key the accused agent's own card publishes:
 * the party BNA measured, saying BNA got it wrong. `advisory` is anyone else —
 * a researcher, a competitor, a monitoring service.
 *
 * Both are logged. Only `full` starts the clock, and only `full` marks a leaf
 * `disputed`, because `disputed` is a state on the path to exclusion and
 * letting any passer-by put a leaf on that path is precisely the abuse §5
 * exists to prevent. An advisory filing is visible to anyone reading the log
 * and to BNA's own queue; it simply cannot move a grade on its own.
 */
export const WEIGHTS = Object.freeze(["full", "advisory"]);

/** Terminal states. `timeout` resolves as `upheld` — silence resolves against BNA. */
export const RESOLUTIONS = Object.freeze(["withdrawn", "upheld", "timeout"]);

/**
 * @param {unknown} value
 * @returns {number | null}
 */
function instant(value) {
  if (typeof value !== "string") return null;
  const parsed = Date.parse(value);
  return Number.isNaN(parsed) ? null : parsed;
}

/**
 * @param {unknown} value
 * @returns {value is Record<string, any>}
 */
function isRecord(value) {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

/**
 * @param {unknown} now
 * @returns {number}
 */
function requireInstant(now) {
  const parsed = typeof now === "number" ? now : instant(now);
  if (parsed === null || !Number.isFinite(parsed)) {
    throw new TypeError("an explicit `now` is required: these rules never read a clock");
  }
  return parsed;
}

/**
 * @typedef {"open" | "withdrawn" | "upheld" | "timeout"} ContradictionState
 * @typedef {{
 *   state: ContradictionState,
 *   weight: "full" | "advisory",
 *   filedAt: string,
 *   deadline: string | null,
 *   resolvedAt: string | null,
 *   claimant: string,
 *   class: string,
 *   leafHash: string
 * }} ContradictionStatus
 */

/**
 * The state of one contradiction, given its filing, any resolution leaves
 * against it, and the moment being asked about.
 *
 * A filing with no resolution is `open` until its deadline, and `timeout`
 * after it. The transition is a fact about the current time rather than an
 * event that has to fire, so the log cannot end up in a state where a deadline
 * passed and nothing noticed.
 *
 * @param {unknown} filing a contradiction leaf
 * @param {unknown[]} resolutions resolution leaves referring to it
 * @param {number | string} now
 * @returns {ContradictionStatus | null} null if the filing is not well-formed
 */
export function contradictionStatus(filing, resolutions, now) {
  const at = requireInstant(now);
  if (!isRecord(filing) || filing.type !== "contradiction") return null;

  const filedAt = instant(filing.filedAt);
  if (filedAt === null) return null;
  if (typeof filing.leafHash !== "string" || typeof filing.claimant !== "string") return null;
  if (!CONTRADICTION_CLASSES.includes(filing.class)) return null;

  const weight = filing.weight === "advisory" ? "advisory" : "full";

  /** @type {ContradictionStatus} */
  const base = {
    state: "open",
    weight,
    filedAt: filing.filedAt,
    // Only a full-weight filing runs a clock. An advisory one stays open until
    // somebody acts on it, forever if need be — it cost its claimant nothing
    // to file, so it may not cost BNA a leaf by default.
    deadline: weight === "full" ? new Date(filedAt + RESPONSE_DEADLINE_MS).toISOString() : null,
    resolvedAt: null,
    claimant: filing.claimant,
    class: /** @type {string} */ (filing.class),
    leafHash: filing.leafHash
  };

  // An explicit resolution always wins over the deadline. The earliest one
  // counts: a later leaf cannot reopen a decision, only a new filing can.
  const decided = (Array.isArray(resolutions) ? resolutions : [])
    .filter(
      (leaf) =>
        isRecord(leaf) &&
        leaf.type === "resolution" &&
        RESOLUTIONS.includes(/** @type {string} */ (leaf.state)) &&
        instant(leaf.decidedAt) !== null
    )
    .map((leaf) => /** @type {Record<string, any>} */ (leaf))
    .sort((a, b) => /** @type {number} */ (instant(a.decidedAt)) - /** @type {number} */ (instant(b.decidedAt)))[0];

  if (decided) {
    return {
      ...base,
      state: /** @type {ContradictionState} */ (decided.state),
      resolvedAt: decided.decidedAt
    };
  }

  if (weight === "full" && at >= filedAt + RESPONSE_DEADLINE_MS) {
    // §3: no response in 30 days resolves as upheld. Any other default makes
    // stonewalling a winning strategy for the party that controls the log.
    return { ...base, state: "timeout", resolvedAt: base.deadline };
  }

  return base;
}

/**
 * @param {ContradictionState} state
 * @returns {boolean} whether this state excludes the accused leaf from scoring
 */
export function isUpholding(state) {
  return state === "upheld" || state === "timeout";
}

/**
 * The evidence grade of an observation, given everything filed against it.
 *
 * Order matters: an upheld contradiction outranks an open one, which outranks
 * a receipt. A leaf can be both countersigned and poisoned — the vendor signed
 * for it and a contradiction against it was later upheld — and `poisoned` is
 * what must be reported, because that is the grade that keeps it out of a
 * score.
 *
 * @param {unknown} observation
 * @param {{ contradictions?: unknown[], resolutions?: unknown[], receiptGrade?: "attested" | "logged" }} history
 * @param {number | string} now
 * @returns {"attested" | "logged" | "disputed" | "poisoned"}
 */
export function deriveGrade(observation, history, now) {
  const at = requireInstant(now);
  const filings = Array.isArray(history?.contradictions) ? history.contradictions : [];
  const resolutions = Array.isArray(history?.resolutions) ? history.resolutions : [];

  let disputed = false;
  for (const filing of filings) {
    const against = resolutions.filter(
      (leaf) => isRecord(leaf) && leaf.contradictionHash === contradictionHashOf(filing)
    );
    const status = contradictionStatus(filing, against, at);
    if (status === null) continue;

    if (isUpholding(status.state)) return "poisoned";
    // Only a full-weight open filing disputes. See WEIGHTS.
    if (status.state === "open" && status.weight === "full") disputed = true;
  }

  if (disputed) return "disputed";
  return history?.receiptGrade === "attested" ? "attested" : "logged";
}

/**
 * The hash a resolution leaf uses to name the filing it resolves.
 *
 * Filings carry it as `selfHash` when the log knows it; otherwise resolutions
 * are matched by the accused leaf plus claimant, which is unique per filing in
 * practice and keeps this function pure.
 *
 * @param {unknown} filing
 * @returns {string}
 */
export function contradictionHashOf(filing) {
  if (!isRecord(filing)) return "";
  if (typeof filing.selfHash === "string") return filing.selfHash;
  return `${filing.leafHash}:${filing.claimant}:${filing.filedAt}`;
}

/**
 * Whether a leaf may contribute to a published number.
 *
 * `poisoned` is excluded. `disputed` is **not** — and this is the rule most
 * likely to be changed by someone who has not thought it through. If filing a
 * contradiction removed a leaf from scoring immediately, any vendor could
 * delete their own failures by filing spurious disputes and never following
 * up. Removal has to require adjudication.
 *
 * @param {string} grade
 * @returns {boolean}
 */
export function countsTowardScore(grade) {
  return grade !== "poisoned";
}

/**
 * The published deprioritisation rule — §5.
 *
 * A claimant whose filings are repeatedly withdrawn or rejected loses standing,
 * by a rule computed from the log rather than by anyone's judgement. Published
 * here as code so that a claimant can compute their own standing and see it
 * coming, which is the difference between a rule and a punishment.
 *
 *   standing = upheld / (upheld + withdrawn), over resolved full-weight filings
 *
 * Fewer than `MIN_RESOLVED` resolved filings means full standing: a new
 * claimant is not penalised for having no record, and a single withdrawn
 * filing does not silence anyone.
 *
 * @param {unknown[]} filings every filing by this claimant
 * @param {unknown[]} resolutions every resolution leaf
 * @param {number | string} now
 * @returns {{ standing: number, resolved: number, upheld: number, withdrawn: number, deprioritised: boolean }}
 */
export function claimantStanding(filings, resolutions, now) {
  const at = requireInstant(now);
  const MIN_RESOLVED = 5;
  const THRESHOLD = 0.34;

  let upheld = 0;
  let withdrawn = 0;

  for (const filing of Array.isArray(filings) ? filings : []) {
    const against = (Array.isArray(resolutions) ? resolutions : []).filter(
      (leaf) => isRecord(leaf) && leaf.contradictionHash === contradictionHashOf(filing)
    );
    const status = contradictionStatus(filing, against, at);
    if (status === null || status.weight !== "full") continue;
    if (isUpholding(status.state)) upheld += 1;
    else if (status.state === "withdrawn") withdrawn += 1;
  }

  const resolved = upheld + withdrawn;
  const standing = resolved < MIN_RESOLVED ? 1 : upheld / resolved;
  return {
    standing,
    resolved,
    upheld,
    withdrawn,
    deprioritised: resolved >= MIN_RESOLVED && standing < THRESHOLD
  };
}

/**
 * The public defect rate — §6.
 *
 * Computed from log leaves rather than from a curated table, so the page cannot
 * be edited without editing the log, and the log cannot be edited without
 * breaking every consistency proof ever issued against it.
 *
 * This is the most uncomfortable number BNA publishes, and it is supposed to
 * be. At some point it will contain a figure BNA would rather not print; the
 * construction guarantees that, since suppression is detectable. That is the
 * product, not a bug in it.
 *
 * @param {{ observations?: unknown[], contradictions?: unknown[], resolutions?: unknown[] }} log
 * @param {number | string} now
 * @returns {{ quarter: string, filed: number, upheld: number, withdrawn: number, timedOut: number, open: number, observations: number, upheldPerMillion: number | null }[]}
 */
export function defectRate(log, now) {
  const at = requireInstant(now);
  const contradictions = Array.isArray(log?.contradictions) ? log.contradictions : [];
  const resolutions = Array.isArray(log?.resolutions) ? log.resolutions : [];
  const observations = Array.isArray(log?.observations) ? log.observations : [];

  /** @param {unknown} value @returns {string | null} */
  const quarterOf = (value) => {
    const parsed = instant(value);
    if (parsed === null) return null;
    const date = new Date(parsed);
    return `${date.getUTCFullYear()}-Q${Math.floor(date.getUTCMonth() / 3) + 1}`;
  };

  /** @type {Map<string, any>} */
  const quarters = new Map();
  const bucket = (/** @type {string} */ quarter) => {
    if (!quarters.has(quarter)) {
      quarters.set(quarter, {
        quarter,
        filed: 0,
        upheld: 0,
        withdrawn: 0,
        timedOut: 0,
        open: 0,
        observations: 0,
        upheldPerMillion: null
      });
    }
    return quarters.get(quarter);
  };

  for (const observation of observations) {
    const quarter = isRecord(observation) ? quarterOf(observation.requestedAt) : null;
    if (quarter) bucket(quarter).observations += 1;
  }

  for (const filing of contradictions) {
    const quarter = isRecord(filing) ? quarterOf(filing.filedAt) : null;
    if (!quarter) continue;
    const against = resolutions.filter(
      (leaf) => isRecord(leaf) && leaf.contradictionHash === contradictionHashOf(filing)
    );
    const status = contradictionStatus(filing, against, at);
    if (status === null) continue;

    const row = bucket(quarter);
    row.filed += 1;
    if (status.state === "upheld") row.upheld += 1;
    else if (status.state === "timeout") row.timedOut += 1;
    else if (status.state === "withdrawn") row.withdrawn += 1;
    else row.open += 1;
  }

  return [...quarters.values()]
    .map((row) => ({
      ...row,
      // Timeouts count as upheld here, because they are: §3 resolves silence
      // against BNA, and a defect rate that quietly excluded them would be
      // reporting only the errors BNA chose to admit.
      upheldPerMillion:
        row.observations === 0
          ? null
          : Number((((row.upheld + row.timedOut) / row.observations) * 1_000_000).toFixed(2))
    }))
    .sort((a, b) => (a.quarter < b.quarter ? -1 : 1));
}

/**
 * Open full-weight filings, oldest first, with the age §7's alerting needs.
 *
 * The thresholds are returned rather than acted on: this package does not send
 * anything. A caller that wants to alert reads `alertAt` and decides.
 *
 * @param {unknown[]} contradictions
 * @param {unknown[]} resolutions
 * @param {number | string} now
 * @returns {{ leafHash: string, claimant: string, class: string, filedAt: string, deadline: string | null, ageDays: number, alertAt: number | null }[]}
 */
export function openQueue(contradictions, resolutions, now) {
  const at = requireInstant(now);
  const ALERT_DAYS = [1, 7, 21, 28];

  return (Array.isArray(contradictions) ? contradictions : [])
    .map((filing) => {
      const against = (Array.isArray(resolutions) ? resolutions : []).filter(
        (leaf) => isRecord(leaf) && leaf.contradictionHash === contradictionHashOf(filing)
      );
      const status = contradictionStatus(filing, against, at);
      if (status === null || status.state !== "open") return null;

      const ageDays = Math.floor((at - /** @type {number} */ (instant(status.filedAt))) / 86_400_000);
      const alertAt = [...ALERT_DAYS].reverse().find((day) => ageDays >= day) ?? null;
      return {
        leafHash: status.leafHash,
        claimant: status.claimant,
        class: status.class,
        filedAt: status.filedAt,
        deadline: status.deadline,
        ageDays,
        alertAt
      };
    })
    .filter((row) => row !== null)
    .map((row) => /** @type {NonNullable<typeof row>} */ (row))
    .sort((a, b) => (a.filedAt < b.filedAt ? -1 : 1));
}
