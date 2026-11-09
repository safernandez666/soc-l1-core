---
target: SOC L1 Core — dashboard.html + app-wide
total_score: 25
max_score: 40
na_heuristics: 
p0_count: 1
p1_count: 2
target_identity: "file:/Users/santiago/Proyects/soc-l1-core/SOC L1 Core — dashboard.html + app-wide"
timestamp: 2026-11-06T12-13-40Z
slug: soc-l1-core-dashboard-html-app-wide
---
Method: dual-agent (A: design review sub-agent · B: detector + browser evidence sub-agent)

## Design Health Score

| # | Heuristic | Score | Key Issue |
|---|-----------|-------|-----------|
| 1 | Visibility of System Status | 2 | "Actualizado: HH:MM:SS", disabled-while-loading buttons, pending-approval badge all work. The topbar search gives zero feedback on submit, and raw `e.message` leaks into error UI on 8+ call sites. |
| 2 | Match Between System and Real World | 3 | Spanish SOC terminology used fluently and consistently. Docked for raw API routes in user-facing prose ("(GET /dashboard/kpis)") on every page. |
| 3 | User Control and Freedom | 3 | Every overlay closes via X/Escape/backdrop. No unsaved-form warning on guardrails, no undo-toast after a toggle. |
| 4 | Consistency and Standards | 2 | Shared tag classes and overlay shape reused deliberately across pages. Docked hard: dark mode is internally inconsistent with itself — see P0. |
| 5 | Error Prevention | 3 | `confirm()` + "no se puede deshacer" on guardrail delete, backed by a real server-side role check. Toggle switches fire with no confirm. |
| 6 | Recognition Rather Than Recall | 4 | Every icon is text-labeled. Priority/status/risk-score always inline, never requiring memorization. |
| 7 | Flexibility and Efficiency of Use | 1 | No keyboard shortcuts beyond Escape. No bulk select, no column sort in the incidents queue — confirmed live with 18+ near-duplicate rows an analyst can only triage one at a time. |
| 8 | Aesthetic and Minimalist Design | 3 | Restrained single-hue palette, generous whitespace. Docked for Marketplace's unbalanced empty space and broken chart-legend swatches. |
| 9 | Error Recovery | 2 | Empty states are excellent and explain *why*. The actual failure path is the opposite discipline: raw DOMException text surfaced verbatim. |
| 10 | Help and Documentation | 2 | No help menu or onboarding, but real inline documentation exists (intro paragraphs, MITRE synopsis panel, guardrail field explanations). |
| **Total** | | **25/40** | **Acceptable** |

## Audit Health Score (technical, 5 dimensions)

| # | Dimension | Score | Key Finding |
|---|-----------|-------|-------------|
| 1 | Accessibility | 1 | Systemic WCAG AA contrast failures in dark mode (see P0) — widespread, but structure/labels/keyboard support are otherwise solid. |
| 2 | Performance | 4 | Clean. No layout thrash, no `will-change` overuse, compositor-only animations, no unoptimized assets. |
| 3 | Theming | 1 | Real theme-switching bug: several CSS variables never got a dark-mode override and silently keep light-mode values (see P0). |
| 4 | Responsive Design | 3 | incidents.html verified clean at 390×844 (no overflow, graceful stacking). mitre.html/dashboard.html not tested at mobile width — flagged as untested, not passed. |
| 5 | Implementation Integrity | 3 | Detector's 48 raw findings collapse to one real systemic pattern (nested cards) plus a few isolated true positives; no systemic "generic/AI slop" drift. |
| **Total** | | **12/20** | **Acceptable** |

## Design Specificity Verdict

**Largely authored for this product, not a generic reskin.** The MITRE ATT&CK Kanban (181 techniques × 14 tactics, scroll-fade hint that only shows when there's really more to scroll, synopsis click-through), the guardrails rule builder, the incident timeline's done/success/error/pending states, and the risk/priority/status vocabulary are all specific to a SOC analyst's real job — none of it is interchangeable with an unrelated product. The sidebar/topbar/KPI-card chrome is openly TailAdmin-derived, which is correctly treated as generic admin-shell plumbing, not product character (declared as such in the CSS header comment).

**Deterministic scan**: 57 raw detector findings (54 warning / 3 advisory) across 8 live pages, collapsing to a handful of real patterns after dedup/verification — see Priority Issues. incidents.html and config.html had 0 CLI findings, which is notable: it's not that those pages are flawless, it's that the CLI detector only evaluates light-theme computed styles and has a blind spot for dark-mode-only defects — exactly where this run's most serious bug lives.

**Visual overlay**: succeeded, against expectation — `impeccable live-server` ran against the lab host, the overlay script loaded in a live browser tab, and the console reported 8 confirmed findings (6× nested-cards + 1× flat-type-hierarchy + 1× straggler) directly matching the CLI's selectors on dashboard.html, with orange "NESTED CARDS" labels rendered on the actual page. Server was stopped cleanly afterward.

## Overall Impression

A genuinely well-built, honest tool — the empty-state discipline and the MITRE Kanban are real craft, not template dressing — undercut by one severe, very fixable regression from this session's own color-system work: several CSS gray tokens never got a dark-mode override, so secondary text across nearly every page is reading at 1.27:1–3.03:1 contrast in dark mode (WCAG AA needs 4.5:1). The second-biggest gap is efficiency, not polish: a SOC analyst triaging a real incident queue has no sort, no bulk action, and no working search, which matters more here than on a typical dashboard because the entire point of this tool is triage throughput.

## What's Working

1. **The MITRE ATT&CK Kanban** — scroll-fade hint that only appears when there's genuinely more content (verified in `updateKanbanScrollHint`), synopsis click-through reusing the incidents slideover shape. Not available in any off-the-shelf template; built for this exact domain problem.
2. **Honest, never-fabricated empty states** — "Sin datos de geolocalización todavía (ningún plugin la provee aún)", "No hay actividad reciente todavía." Every empty state explains *why*, consistently across all pages checked. Rare discipline.
3. **The incident detail timeline** — a vertical stepper with distinct done/success/error/info/pending states, built in vanilla CSS/JS with no charting library, reused cleanly between two pages.

## Priority Issues

**[P0] Dark mode has a real, systemic WCAG AA contrast failure — root cause confirmed**
- **Why it matters**: `[data-theme="dark"]` in `api/tailwind/input.css` redefines gray-700/800/900/950 and `--color-gray-dark` (the background-layer steps) but never touches gray-25 through gray-600. Every one of those keeps its light-mode value — alpha tints meant to sit on a *white* background (gray-100/200, used for `.section h3` and others), or solid dark-navy text meant to read on *white* (gray-400/500, used for `.section p`, `.kpi-label`, `.kpi-sub`, `th`, `.side-nav a`, `.form-row label`) — against dark-mode's now-dark backgrounds. Computed live, both independently: `.section h3` ≈ 1.27:1, `.section p`/`.kpi-label`/`.kpi-sub` ≈ 1.69:1, `.side-nav a` ≈ 3.03:1, `th` ≈ 2.91:1. All fail WCAG AA (4.5:1 normal text / 3:1 large text). This affects nearly every page since these are shared component classes, and it's the one place this session's own dark-mode work wasn't actually re-checked in dark mode. The CLI detector missed this entirely (it only evaluates light-theme computed styles) — only caught by direct browser measurement.
- **Fix**: Add `--color-gray-100` through `--color-gray-600` (at minimum 400/500, which cover the confirmed-broken selectors) to the `[data-theme="dark"]` override block in `input.css`, with values that read light-on-dark instead of dark-on-light.
- **Suggested command**: `/impeccable harden` (correctness defect, not a style preference).

**[P1] The topbar search box is a non-functional dead end**
- **Why it matters**: `sidebar.js`'s `buildTopbar()` renders a fully-styled, focusable, labeled search input with no submit handler anywhere in the codebase. It looks exactly like every other working control. This directly contradicts the app's own honesty discipline elsewhere — the "Idioma" menu item, which also does nothing yet, is deliberately dimmed and marked `aria-disabled` with an explanatory title. The search box gets none of that treatment.
- **Fix**: Either wire it to real incident search, or give it the same honest "not yet" treatment "Idioma" already has.
- **Suggested command**: `/impeccable clarify` (if stubbing honestly) or `/impeccable optimize` (if wiring it up).

**[P1] No bulk actions or column sorting in the incidents queue**
- **Why it matters**: Live data showed 18+ near-identical rows (same priority, same risk score) with zero way to select them as a batch or sort by risk score — the one thing that should drive triage order. For a tool whose whole value is triage throughput, this is the biggest gap for a power user.
- **Fix**: Add a row-select checkbox column + bulk action bar, and make Risk Score / age column headers clickable sort toggles — using data already on every row, no new data needed.
- **Suggested command**: `/impeccable optimize` or `/impeccable layout`.

**[P2] Nested-card pattern is real but mixed-severity, and 48 raw findings are one root cause**
- **Why it matters**: `.section` is a bordered/shadowed card, and `.kpi-card`/`.plugin-card`/`.gr-card`/`.mitre-stat` are each independently bordered inside it — confirmed via computed styles (e.g. marketplace: both borders `1px solid rgb(51,65,92)`). 36 of the 48 raw findings are the MITRE Kanban's lane-card-in-column-card structure, which is a conventional, expected Kanban affordance, not slop — weight that lower. The dashboard/marketplace/guardrails/profile instances (12 of 48) are plain stat-card-in-panel nesting with less functional justification and are the stronger candidates to flatten.
- **Fix**: For the non-Kanban instances, drop the inner card's own border/shadow and rely on spacing + a divider instead, per the detector's own guidance.
- **Suggested command**: `/impeccable layout` or `/impeccable distill`.

**[P2] Chart.js legend swatches render as hollow, color-less boxes**
- **Why it matters**: "Incidentes por prioridad"'s 4 legend markers render as empty outlined squares, not filled swatches, in both themes — because the chart's `backgroundColor` is a scriptable gradient function (correct for the area fill) that Chart.js's legend renderer can't flatten into a solid swatch. With most priority lines currently near zero and overlapping, the legend is the only color-to-priority mapping available, and it's broken.
- **Fix**: Add a `generateLabels` override that returns each dataset's solid `borderColor` for the legend swatch instead of reusing the gradient fill color.
- **Suggested command**: `/impeccable harden`.

**[P2] Destructive actions carry no visual danger signal**
- **Why it matters**: `.btn-danger` resolves to `--color-error-500`, which in light mode is literally `#001233` — identical to the darkest gray step. A `confirm()` dialog does back the real delete, but the button itself is visually indistinguishable from any other dark/emphasized button; the only signal is the word "Eliminar." Direct, understandable consequence of the no-red palette, not fixable by just adding red back.
- **Fix**: Reserve the single most saturated palette anchor exclusively for destructive actions, so vividness itself becomes the danger cue — same logic the dark-theme success/error-inversion already uses elsewhere in this palette.
- **Suggested command**: `/impeccable colorize`.

**[P3] Isolated login.html defects (detector-confirmed)**
- `tiny-text`: `.login-mode` renders at 11.5px, under the 12px floor.
- `codex-grid-background`: `.login-brand-side::before` draws a two-axis hairline grid + radial fade — a known generated-UI tell. The source already carries a developer comment questioning whether login should have its own palette, so this was a known tension point before this audit.
- `edge-flush-cards`: mitre.html's Kanban right edge clips the 5th column with no gutter, asymmetric with the left edge's correct 24px inset.
- **Suggested command**: `/impeccable polish`.

## Persona Red Flags

**Alex (Power User)**: No keyboard shortcuts beyond Escape. Can't bulk-select or sort the 18+ duplicate alerts observed live. The search box he'd reflexively use does nothing.

**Sam (Accessibility)**: The dark-mode contrast failures above fail WCAG AA by a wide margin and aren't fixable by zooming — it's a color problem, not a size problem. The MITRE Kanban's covered/not-covered signal is a color-only `aria-hidden` dot with no text equivalent on the card itself. Credit where due: every overlay is Escape/backdrop-dismissible and the user menu has a deliberate `focusout`-based close engineered for keyboard tab-out.

**Jordan (First-Timer)**: Every page's intro paragraph includes a raw API route meaningless to a new analyst. MITRE technique IDs show with no inline definition until clicked. Jordan is the persona most harmed by the fake search box — no way to know it's inert.

## Minor Observations

- Marketplace's empty space below 2 connector cards reads as unfinished, not intentionally minimal.
- Mini-bar-list widgets ("Ataques por país", "Incidentes por equipo") have no drill-down/CTA, unlike almost every other widget.
- Trend badges don't state their comparison baseline inline.
- Badge/tag colors are hardcoded hex pairs per theme inside page `<style>` blocks instead of referencing CSS vars — a maintainability smell, not a bug (each theme's pair is correct), but duplicated across 5+ files.
- `prefers-reduced-motion` has no override anywhere — low severity in practice (the two animations are subtle, compositor-cheap, non-blocking) but worth closing.
- `gray-on-color` detector finding on login.html is a false positive as an accessibility claim (computed 5.0:1, passes AA) — may still be a valid "looks washed out" aesthetic nit, but should not be cited as a WCAG violation.

## Questions to Consider

1. Dark mode's contrast failure is severe and systemic. Was it re-checked after this session's color-token work, or only eyeballed in light mode? If the latter, what else from today's redesign hasn't actually been screenshotted in dark mode?
2. The search box has sat there, fully interactive-looking, doing nothing. Is global search actually planned, or should it get "Idioma"'s honest not-yet treatment?
3. With the incident count climbing, is "load more + two dropdowns" really the intended triage model, or is this the one place where borrowing TailAdmin's sort/select/bulk pattern stops being decorative and becomes the actual point of the product?

## TailAdmin Comparison

**Worth borrowing (no fabricated data required):**
1. Sortable column headers + real pagination (Logistics) → apply directly to incidents.html; the data (`risk_score`, `created_at`) already exists on every row.
2. Status-filter tabs as a segmented control (Logistics) → replace incidents.html's Estado `<select>` with the same segmented-control pattern dashboard.html already uses for Día/Semana/Mes.
3. Trend captions stating the comparison baseline (Analytics) → costs nothing to add, removes ambiguity on the existing trend badges.
4. Live-counter widget treatment (Analytics) → upgrade the presentation of the real `incidents_open` number, not new data.
5. Icon-per-event-type on the activity feed (SaaS) → distinct icon per event type instead of a uniform blue dot, using data the feed already has.

**Wrong for SOC L1 (would require fabricating data, or wrong register):**
1. "Objetivo mensual" radial gauge + congratulatory copy — there's no real "goal" concept here, and more incidents is never something to celebrate (the codebase's own trend-badge comment already reasons about this).
2. World map with dot pins — the conceptual equivalent ("Ataques por país") is honestly empty today because no geo-IP plugin exists; copying the map pattern now means rendering pins with no backing data.
3. Donut/ring charts for categorical breakdowns — SOC L1's mini-bar-lists are the more honest choice for open-ended, unbounded category sets (unknown number of agents/countries).
4. Decorative illustrations / product photography — zero security-triage value, no real equivalent asset to use instead of stock imagery.
5. Informal/celebratory copy register generally — SOC L1's flat, factual tone is correct for an incident-response tool.
