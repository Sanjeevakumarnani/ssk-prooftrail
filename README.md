# SSK ProofTrail

**Live: https://ssk-prooftrail.vercel.app** · Code: https://github.com/Sanjeevakumarnani/ssk-prooftrail

**Autonomous security testing where every finding keeps its receipt.**
Built by [Suguru Sanjeeva Kumar](https://www.ssksanjeevakumar.in) · [LinkedIn](https://www.linkedin.com/in/ssksanjeevakumar)

> **Proof, not claims:** the authorization gate refuses to create a task without an ownership/written-permission confirmation (verified in headless-browser tests, local and on the deployed build); a full auto-mode run completed 14 planner/worker steps producing 5 findings, 20 facts, 11 assets and 16 traffic receipts with a downloadable Markdown report; live deployment verified asset-by-asset (all 200) with CSP/HSTS/nosniff/frame-DENY headers from day one.

A planner splits your goal into intents. Workers execute them. Everything tried, found and decided is written into two linked graphs — the **asset graph** (what exists) and the **exploration graph** (what was tried, what it produced, and why) — with anchors between them. Every finding is bound to a captured request/response evidence pair. Risky steps wait for your stamp.

## Run it

Static site, no build step:

```sh
cd ssk-prooftrail
python3 -m http.server 8000
# open http://localhost:8000
```

Deployable as-is to Vercel / GitHub Pages / any static host.

## Features

- **Authorization gate (hard):** no task without a target domain, an explicit "I own this target or have written permission" confirmation, and scope rules (allowed hosts/paths + deny list). Deny-listed assets are skipped by the engine and logged.
- **Tasks:** goal, target, intensity (gentle/standard/deep), step + token budgets, approval mode (ask-me / auto). Multiple tasks, persisted in `localStorage`.
- **Planner/worker lab engine:** deterministic seeded engine; planner dispatches intents (recon, DNS, TLS, headers, exposed files, auth surface, session flags, injection surface, access control, rate limiting, CORS, error handling, retest, report), named workers claim them, facts/findings/assets/traffic are produced, uncovered directions are dispatched next. Play/pause/step/speed, live timestamped event log, auto-stop at budget.
- **Real passive checks (live in your browser):** DNS A/AAAA/MX/TXT/NS via DNS-over-HTTPS (dns.google), SPF + DMARC assessment from real TXT records, HTTPS reachability timing, robots.txt and security.txt attempts. CORS-blocked results are reported honestly as "verify server-side", never faked as missing.
- **Dual graphs:** interactive SVG asset graph and exploration graph with anchor links; click any node for detail; coverage % computed from tested assets.
- **Findings board:** severity stamps with scores, "why this severity" explanation, fix guidance, evidence receipt (request/response pair), status workflow (open/verified/fixed/false-positive), retest (real re-query for DNS findings), deduplication with seen-count, search/filter/sort.
- **Approvals queue + audit trail:** risky intents pause in ask-me mode; approve/deny decisions are logged; approval auto-resumes the trail.
- **Budgets & noise governor:** step/token meters, noise level, budget brake.
- **Traffic recorder:** captured request/response pairs from engine + real checks, click to inspect.
- **Report export:** Markdown + JSON download, copy-summary.
- **Extras:** dashboard with real counts, clearly-labelled deletable sample task, dark/light (paper/ink) theme, command palette (Ctrl+K), keyboard shortcuts (N, R, /, 1–7, ?), reduced-motion support, mobile-recomposed layout.

## Honest limits

- The lab engine is **simulated execution of the real workflow** — it does not run exploits or real scanners. Lab findings are labelled "(lab)" / "lab engine" everywhere.
- Real checks are passive and browser-bound: cross-origin status/headers are not readable, so some checks can only confirm reachability or DNS facts. Anything the browser cannot confirm is labelled "verify server-side".
- Data lives in your browser's `localStorage` only. No server, no accounts, nothing leaves the browser except the passive check requests themselves.
- Only test systems you own or have written permission to test.

## Design

Receipt/evidence identity: ink + receipt-paper + signal-red stamp accent, Archivo / Instrument Serif / JetBrains Mono, perforated receipt cards, stamped severity marks. One moving moment: the exploration graph growing live as the engine runs.
