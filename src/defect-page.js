// SPDX-License-Identifier: Apache-2.0

import { defectRate } from "./contradiction.js";

/**
 * The public defect rate — SURFACE-05 §6.
 *
 * BNA publishes its own error rate: how many measurements were contradicted,
 * how many contradictions were upheld, and how many were resolved against BNA
 * by silence. This is the single most uncomfortable page on the site, and it is
 * supposed to be.
 *
 * It is rendered from log leaves rather than from a curated table. That is the
 * whole design: the numbers cannot be edited without editing the log, and the
 * log cannot be edited without breaking every consistency proof ever issued
 * against it. A page BNA could quietly correct would be worth nothing.
 *
 * At some point this will contain a figure BNA would rather not print. The
 * construction guarantees that, since suppression is detectable. That is the
 * product, not a defect in it.
 */

/**
 * Thousands separators, without `toLocaleString`.
 *
 * A published page must render identically wherever it is generated. Node's
 * default locale depends on how the binary was built, so the same log could
 * produce "500,000" on one machine and "500000" on another — a diff in a page
 * whose whole claim is that it is a faithful function of the log.
 *
 * @param {number} value
 * @returns {string}
 */
function group(value) {
  return String(value).replace(/\B(?=(\d{3})+(?!\d))/g, ",");
}

/**
 * @param {string} value
 * @returns {string}
 */
function esc(value) {
  return String(value).replace(
    /[&<>"']/g,
    (character) =>
      ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[character] ?? character
  );
}

/**
 * Render the defect-rate page as a self-contained HTML document.
 *
 * Returns markup rather than writing a file: this package does no I/O, and the
 * caller — a build step, a handler, a static generator — decides where it goes.
 *
 * @param {{ observations?: unknown[], contradictions?: unknown[], resolutions?: unknown[] }} log
 * @param {number | string} now
 * @param {{ title?: string }} [options]
 * @returns {string}
 */
export function renderDefectRatePage(log, now, options = {}) {
  const rows = defectRate(log, now);
  const title = options.title ?? "BNA — contradictions and defect rate";

  const totals = rows.reduce(
    (sum, row) => ({
      filed: sum.filed + row.filed,
      upheld: sum.upheld + row.upheld,
      withdrawn: sum.withdrawn + row.withdrawn,
      timedOut: sum.timedOut + row.timedOut,
      open: sum.open + row.open,
      observations: sum.observations + row.observations
    }),
    { filed: 0, upheld: 0, withdrawn: 0, timedOut: 0, open: 0, observations: 0 }
  );

  const body =
    rows.length === 0
      ? `<tr><td colspan="7" class="empty">No contradictions have been filed. This table is generated from the log, so an empty table means an empty log — not a table nobody has filled in.</td></tr>`
      : rows
          .map(
            (row) => `<tr>
      <th scope="row">${esc(row.quarter)}</th>
      <td>${group(row.observations)}</td>
      <td>${row.filed}</td>
      <td>${row.upheld}</td>
      <td>${row.timedOut}</td>
      <td>${row.withdrawn}</td>
      <td class="rate">${row.upheldPerMillion === null ? "—" : row.upheldPerMillion.toFixed(2)}</td>
    </tr>`
          )
          .join("\n");

  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>${esc(title)}</title>
<style>
  :root { color-scheme: light dark; --ink: #1a1714; --faint: #6b625a; --rule: #d9d2c9; --bg: #f7f4ef; --red: #8c2f1f; }
  @media (prefers-color-scheme: dark) {
    :root { --ink: #ece7e0; --faint: #9b9188; --rule: #3a3531; --bg: #16130f; --red: #d4735e; }
  }
  body { margin: 0; padding: 3rem 1.5rem; background: var(--bg); color: var(--ink);
         font: 16px/1.6 ui-sans-serif, system-ui, -apple-system, sans-serif; }
  main { max-width: 54rem; margin: 0 auto; }
  h1 { font-size: 1.9rem; margin: 0 0 .5rem; letter-spacing: -0.02em; }
  .lede { color: var(--faint); max-width: 42rem; }
  .wrap { overflow-x: auto; margin: 2rem 0; }
  table { border-collapse: collapse; width: 100%; min-width: 40rem; font-variant-numeric: tabular-nums; }
  th, td { text-align: right; padding: .6rem .8rem; border-bottom: 1px solid var(--rule); }
  thead th { text-align: right; font-size: .78rem; text-transform: uppercase;
             letter-spacing: .06em; color: var(--faint); font-weight: 600; }
  tbody th, thead th:first-child { text-align: left; }
  .rate { color: var(--red); font-weight: 600; }
  .empty { text-align: left; color: var(--faint); }
  .note { border-left: 2px solid var(--rule); padding-left: 1rem; color: var(--faint); font-size: .93rem; }
  code { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: .9em; }
</style>
</head>
<body>
<main>
  <h1>Contradictions</h1>
  <p class="lede">
    Every measurement BNA publishes can be contradicted by the party it was made about. This is the
    record of when that happened and who turned out to be right.
  </p>

  <div class="wrap">
    <table>
      <thead>
        <tr>
          <th scope="col">Quarter</th><th scope="col">Observations</th><th scope="col">Filed</th>
          <th scope="col">Upheld</th><th scope="col">Timed out</th><th scope="col">Withdrawn</th>
          <th scope="col">Upheld / million</th>
        </tr>
      </thead>
      <tbody>
${body}
      </tbody>
    </table>
  </div>

  <p class="note">
    <strong>Timed out</strong> means BNA did not respond within 30 days. Those resolve as upheld and
    are counted as upheld in the rate: a defect rate that excluded them would report only the errors
    BNA chose to admit. ${totals.open > 0 ? `<strong>${totals.open}</strong> contradiction${totals.open === 1 ? " is" : "s are"} currently open and not yet counted.` : ""}
  </p>

  <p class="note">
    This page is generated from the log, not from a table someone maintains. The numbers cannot be
    changed without changing the log, and the log cannot be changed without breaking every
    consistency proof ever issued against it. Check it yourself with
    <code>bna audit-score</code>, or reconcile your own records with <code>bna reconcile</code>.
  </p>
</main>
</body>
</html>
`;
}
