# ATT&CK-Native SOC Suite

An open toolkit that treats the MITRE ATT&CK technique ID as the join key across the
detection lifecycle. Two tools share one core:

- **Coverage mapper** (Detect) — maps CrowdStrike Falcon and Rapid7 InsightIDR rules to
  ATT&CK techniques and visualizes gaps.
- **Enrichment extension** (Respond) — takes a critical/high MDR alert, infers the ATT&CK
  techniques involved, extracts and enriches IOCs via VirusTotal, suggests the next
  investigative checks a senior analyst would run, and records the technique observation
  with a coverage snapshot.

The loop that makes it a suite: every alert the enrichment tool processes writes an
*observation* — including whether the technique was covered by a detection **at that
moment**. Over time this answers the question no static coverage matrix can:
*what percentage of real alerts hit techniques we had no rule for?*

## Requirements

- Node.js **22.5+** (uses the built-in `node:sqlite` — zero native dependencies)

## Quick start

```bash
npm install                                # no deps to compile, just workspace linking
npm run sync                               # download ATT&CK Enterprise (STIX) from MITRE
npm run seed                               # load the investigative checks knowledge base
npm run import -- samples/sample-rules-realistic.json  # load a demo ruleset (see note below)
npm run enrich -- samples/sample-alert-falcon.txt
npm run coverage                           # gaps observed in real alerts
```

Two rule files ship under `samples/`:
- **`sample-rules.json`** — a 2-rule smoke test.
- **`sample-rules-realistic.json`** — a **fictional demo ruleset** (40 rules /
  44 techniques covered) modeled on what a reasonably mature Falcon +
  InsightIDR deployment actually detects — encoded PowerShell, LSASS access,
  ransomware behavior, password spray, Kerberoasting, log clearing, and so
  on. It's fictional data for demoing the tool, not a real environment's
  posture — deliberately incomplete, the same way a real SOC's coverage is,
  so `npm run coverage` has genuine, explainable gaps to surface instead of
  either near-zero or near-total coverage.

To enable VirusTotal enrichment, set `VT_API_KEY` (free tier works — the client
auto-throttles to 4 requests/min and prioritizes hashes > URLs > domains > public IPs):

```powershell
$env:VT_API_KEY = "your-key"   # PowerShell
npm run enrich -- path\to\alert.txt
```

## Web UI

The same enrichment and coverage logic is also available as a small React
dashboard on top of a JSON API:

```bash
npm run dev:web     # starts the API (:3001) and the Vite dev server (:5173) together
```

Open the printed `localhost` URL for:
- **Dashboard** — coverage % and an ATT&CK heatmap by tactic, plus techniques
  observed in real alerts.
- **Enrich** — paste alert text in place of `npm run enrich --`.
- **Observations** — the full history written by every enrichment run.

`apps/api` is a thin Express layer over `packages/attack-core` and
`apps/enrichment` — it calls the exact same functions the CLI does
(`runEnrichment`, `getCoverageData`), so the two never disagree. Run
`npm run api` / `npm run web` separately if you'd rather not use `concurrently`.

## How it works

```
Falcon / InsightIDR rules ──► coverage mapper ──► rule ↔ technique mappings ─┐
                                                                             ▼
MDR alert (txt/json) ──► enrichment CLI                            shared ATT&CK core
   1. technique inference (vendor tags first, keyword fallback)      (SQLite, 5 tables)
   2. coverage check per technique                                          ▲
   3. IOC extraction (refangs hxxp / [.] defanging)                         │
   4. VirusTotal enrichment (rate-limited)                                  │
   5. suggested checks (technique → parent → tactic fallback)               │
   6. observation written with was_covered snapshot ────────────────────────┘
```

Design decisions worth knowing:

- **Coverage is computed, never stored** — a SQL view over enabled detections, so the
  mapper and enrichment tool can never disagree.
- **Every mapping records provenance** (`vendor` / `manual` / `inferred`) — Falcon rules
  arrive pre-tagged, custom LEQL queries are mapped by hand, keyword guesses are marked
  as guesses.
- **ATT&CK is version-pinned.** The sync stores which framework version each technique
  came from. This matters: recent ATT&CK versions renamed tactics (e.g. defense-evasion
  split into `stealth` and `defense-impairment`), which silently breaks tools that
  hardcode tactic names.
- **`was_covered` is a snapshot, not a join** — so the history survives even after you
  close the gap.

## Importing your real detections

Export rules from the coverage mapper (or by hand) as JSON:

```json
[
  {
    "source": "falcon",
    "vendor_rule_id": "ioa-001",
    "name": "Encoded PowerShell from Office parent",
    "techniques": ["T1059.001"],
    "provenance": "vendor"
  }
]
```

Then `npm run import -- your-rules.json`.

## Extending the checks knowledge base

`apps/enrichment/src/checks-seed.js` holds the investigative checks, keyed by technique
ID (deep, specific) or tactic name (generic fallback). The resolution order is:
exact technique → parent technique (`T1566.001` → `T1566`) → tactic. Seed depth where
your observations say alerts actually land — the coverage report tells you where.

## Roadmap

- [ ] Webhook intake (receive MDR alerts directly instead of file input)
- [ ] Sandbox detonation step (Hybrid Analysis / Joe Sandbox API)
- [ ] Falcon / InsightIDR API pullers writing straight into `detections`
- [ ] Navigator layer export (observations overlaid on coverage)

## Project structure

```
attack-soc-suite/
├── packages/attack-core/     # schema, db helpers, ATT&CK sync, importer, coverage report
├── apps/enrichment/          # IOC extraction, VT client, inference, checks KB, CLI + runEnrichment()
├── apps/api/                 # Express JSON API wrapping attack-core + enrichment
├── apps/web/                 # Vite + React dashboard (Dashboard / Enrich / Observations)
├── samples/                  # example alerts + rule export for a demo run
└── data/                     # SQLite database (created on first run, gitignored)
```
