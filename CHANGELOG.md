# The Picard Index — Engine Changelog

All notable changes to **The Picard Index (Temporal Parity & Reality Audit)** engine, scoring rules, sector taxonomy, and dashboard interface are documented in this file.

---

## [2.9.1] — 2026-12-11

### Fixed
- **MEME sector could not reach the wires**: the MEME allowlist held only entertainment trade press (Variety, Billboard, Hollywood Reporter, Know Your Meme, Rolling Stone, IGN, The Verge, Deadline, Box Office Mojo, Pitchfork). Viral-culture stories carried mainly by the general wires could not be sourced. Example: the death of Punch, the viral Ichikawa City Zoo macaque, on December 11 (covered by AP, CBS and ABC) was missed by Day 24.

### Changed
- New rule `memeAlsoAllowsStandardDomains` (true): MEME may also cite the structural allowlist (`allowedSourceDomains`). No outlets were added; meme trade press stays out of the structural sectors. MEME caps, the Prong 1 exemption and the no-TCE/TFE rule are unchanged. No story is hard-coded; the judge still decides whether and how much any item moves the index.
- **Anti-Tampering Engine Lock v2.9.1**: `engineSha256` `f204a445e55c87ccbafef4e014cf8217884827c09ec542c0e543bc450a977459`, `promptTemplateSha256` `6938658b27d8a4bede4e0e447fd2eb54a61533a4371b76a1c663f89558c45203`.

---

## [2.9.0] — 2026-12-03

### Changed
- **Judge model lock corrected**: requests to `gemini-2.5-flash` were being served by `gemini-3.5-flash-lite` (API-reported `modelVersion` on the Day 14 run), meaning the provider had rerouted the model name. `judgeModel` is now `gemini-3.5-flash-lite`, the model that actually produced Day 14.
- **Served-model check**: new rule `requireServedModelMatch`. Every Gemini call fails, writing nothing, if the model that answered is not the locked one (a revision suffix such as `-001` or a date is allowed).

### Added
- **Early-data integrity notice** at the top of the About page: entries before Day 14 may be skewed. Days 4–6 were generated ahead of date; Days 8–13 contain unverified or non-existent sources; the Day 14 weekly audit reviewed that material; the model name was rerouted during the period. Historical entries are left unaltered.
- **Anti-Tampering Engine Lock v2.9.0**: `engineSha256` `0d27f166924484b36950d4bcb3473a2cc824d7314058026b1936b8ceb4e6aecc`, `promptTemplateSha256` `879a3c88cab6b1bdbd55bf8b412b34bd31e48b253b69134e82929ec0d38977d1`.

---

## [2.8.0] — 2026-12-03

### Fixed
- v2.7.1 diagnostics showed the gather calls *were* finding real, current news (e.g. AP's "How major US stock indexes fared Monday 11/30/2026", The Guardian's Anthropic encryption story) but often omitted Gemini's search records (`groundingChunks`), so the articles could not be attributed and runs failed.

### Added
- **Independent headline verification**: a headline without search records is checked with an exact-phrase Google News RSS search. It becomes a candidate only if a result's title matches (≥ `headlineMatchMinRatio`, 0.9), its outlet is allowlisted for the sector, and it was published within the window ± `publishedWindowSlackDays` (1). The stored link is the Google News article link; candidates record `verifiedVia` (`groundingSupports` or `googleNewsRss`) and `publishedAt`.
- Google News requests are spaced 1.5 s apart with backoff on HTTP 429.
- **Anti-Tampering Engine Lock v2.8.0**: added `independentHeadlineVerification`, `headlineMatchMinRatio`, `publishedWindowSlackDays`. `engineSha256` `bfc69a6bce1aa6f8b8ca033c298944b773a029b4540a134380f7a5132c9f2fd8`, `promptTemplateSha256` `bad07a8c3352e8abc87e3dc2cc764a5516740b9f10d93dcd08794976a76663de`.

---

## [2.7.1] — 2026-12-03

### Fixed
- First v2.7.0 run: 15 of 16 gather calls answered without searching (the one that searched returned 3 valid articles). Gather prompts now state today's date and that the requested window is after the model's training data, so it must search. Calls that skip search now log the start of their answer for diagnosis.
- `promptTemplateSha256` `4d836a482a40a08c141fc12ddfc4864bcd01d3176bf88e94b3a1f51618440c56`; rules unchanged.

---

## [2.7.0] — 2026-12-03

### Fixed
- **Root cause of failed and fabricated runs**: in the single combined call, the model frequently answered without running Google Search and invented articles and URLs. Checking the sources stored for Days 8–13: every link on outlets that allow automated checks (BBC, NASA, Nature, ICJ, Supreme Court, The Verge, ESA, Know Your Meme, PBS, Billboard) returns 404; Reuters, AP, Bloomberg and AFP block automated checks. Before v2.6.0 these passed unnoticed; v2.6.0's grounding requirement exposed them, so every run since has failed. Existing entries are left unchanged.

### Changed
- **Two-stage pipeline**:
  1. *Gather*: one short, search-only call per sector (4 in parallel) asks for headlines from allowlisted outlets in the date window. Each headline's source is taken from Gemini's `groundingSupports` (Google's own attribution), never from model-written text. Non-allowlisted, unattributed and already-scored sources are dropped. Up to `gatherAttemptsPerSector` (2) tries per sector.
  2. *Judge*: one call without the search tool (so JSON mode is used) scores only the numbered candidates by `candidateId`, under the unchanged scoring rules. Python fills in `source`/`sourceUrl`; unknown ids score 0; sectors with no candidates get a zero "no verified coverage" placeholder. TCE/TFE confirmations use `eventSourceIds`.
- The judge rules are sent as Gemini's `systemInstruction`; the API key is sent in the `x-goog-api-key` header instead of the URL.
- Per-run Gemini call cap raised to 20 (8 sectors × 2 + judge retries). Billing/auth/quota errors still stop the run immediately.
- Entries record `candidateCount`.
- **Anti-Tampering Engine Lock v2.7.0**: added `gatherArticlesPerSector` (4) and `gatherAttemptsPerSector` (2). `promptTemplateSha256` now also covers every sector's gather prompt. `engineSha256` `6d491d557ef778add119563abf638e31a28c5b36d0388fbff368751d0d455487`, `promptTemplateSha256` `41a47069e8b5a7c983c4e1bac0793e2589ebc23517761cfadd692dd594a09a53`.

---

## [2.6.0] — 2026-12-01

### Changed
- **Locked judge model**: `judgeModel` (`gemini-2.5-flash`) is now a canonical rule. The engine no longer falls back to other models; `GEMINI_MODEL` is ignored. Each entry records `judgeModel` and the API-reported `judgeModelVersion`.
- **Grounded sources only**: `sourceUrl` must be a page the model retrieved through Google Search (grounding redirects are resolved and compared by host + path). Allowlisted-but-unretrieved URLs are zeroed with `[UNVERIFIED SOURCE ZEROED]`. A response with under `minVerifiedItemShare` (50%) grounded sources is discarded and retried up to `maxIngestionAttempts` (3); if none qualify, the run fails without writing.
- **Prong 2 memory**: the trailing `historyLookbackDays` (7) of scored items are passed to the model. Sources already scored in that window, or cited twice in one day, are zeroed with `[ALREADY SCORED ZEROED]`.
- **Weekly hindsight audit**: audits the actual prior items; `auditedItems` outside the audit window are discarded.
- **Locked event ranges**: `eventDeltaRanges` (TCE `+2.0..+5.0`, TFE `-15.0..-3.0`) and `parityBounds` moved from code into the lock. A TCE/TFE now needs all four prongs plus a structural `eventSector`, a correctly signed `eventDelta` (clamped to the range), and `eventMinIndependentSources` (2) grounded outlets in `eventSourceUrls`. Previously the event magnitude came from per-item-capped sector sums, which made the TFE floor unreachable.
- **Dashboard**: all model- and search-derived text is HTML-escaped before rendering.
- **Anti-Tampering Engine Lock v2.6.0**: `engineSha256` `79fd42dad89b5afbf9c23003822913ffc81d29308b1302925b8458a2f9514348`, `promptTemplateSha256` `22307cbd074fc7db8828ddb31349ebc6c9e912f93d658583f177f4a2132e7a40`.

---

## [2.5.0] — 2026-11-23

### Added
- **7-Day TCE Convergence Window (`update_parity.py`, `engine_lock.json`)**:
  - A cleared `TCE` now opens a 7-day Convergence Window applying a deterministic `1.25x` multiplier to positive realignment items in matching structural sectors (raising the positive daily cap from `+0.50%` to `+0.63%`, while keeping the negative floor at `-0.50%`).
  - `MEME` is excluded from the multiplier, `TFE`s never open a window, and the window auto-closes if the triggering `TCE` is marked `DISSOLVED` in a Weekly Hindsight Audit.
- **Event Types & Acronyms Reference (`index.html`)**:
  - Added Section 6 to the About modal documenting `STANDARD_DAY`, `WINDOW_HOLD`, `TCE`, `TFE`, `TFE_ORIGIN`, `PFA`, `HISTORIC_EPOCH`, Weekly Hindsight verdicts, and cryptographic provenance terms.

### Changed
- **Anti-Tampering Engine Lock v2.5.0**:
  - Updated `engineSha256` to `af466ddf00d1c449f61635c4f2c172f17ccf5ef1f495ee6713f32201a6b7c0f5` and `promptTemplateSha256` to `532eaa286a0e9766d715020f74f558ab9746e1636dc574f292c7332c3ea5710c`.

---

## [2.4.0] — 2026-11-23

### Added
- **ECDSA P-256 Canonical Provenance & Attestation (`sign_attestation.py`, `verify_index.py`)**:
  - Signs `attestation.json` on every official CI run using a private ECDSA P-256 key stored exclusively in GitHub Secrets (`PICARD_SIGNING_KEY`), publishing `picard_public.pem` and pinning its SHA-256 key fingerprint (`3f7655b2c4ca6b55...`).
  - Added live in-browser verification (`window.crypto.subtle`) and a **Canonical Provenance Modal** in the dashboard so any visitor can verify authenticity against altered clones.
- **Tier-1 Domain Allowlists & Grounding Verification**:
  - Enforced `allowedSourceDomains` across the 7 structural sectors and `allowedMemeDomains` for `MEME` (`+/-0.15%` per item, `+/-0.20%` net sector cap, exempt from Prong 1 / 2014 Test).
  - Unverified `sectorFeed` items are automatically zeroed (`[UNVERIFIED SOURCE ZEROED]`).
- **Prompt Integrity Lock (`promptTemplateSha256`)**:
  - Hashed `build_system_rules_prompt()` across both daily and weekly audit modes (`bb2c8b0d88ed79d0...`) in `engine_lock.json`.

### Changed
- **Deterministic Telemetry Engine (`update_parity.py`)**:
  - Added UTC date gate to prevent future-dated runs and locked Gemini `temperature: 0.0`.
  - Replaced LLM-reported `rawDelta`, `realignment`, `anomalies`, and `eventType` overrides with deterministic Python summation and structured `strictScrutiny` boolean enforcement.
  - Pruned future-dated telemetry entries (Days 7–9) back to Day 6 (`2026-11-23`, `75.9%`).
- **Anti-Tampering Engine Lock v2.4.0**:
  - Updated `engineSha256` to `688623179e9fc4c3206160d41a16ee20da539e9fa0ee9c8f55d94e83af894b1f` and logged the `2026-11-23` Objectivity Audit entry.

---

## [2.3.0] — 2026-11-20

### Added
- **Weekly Hindsight Audit Engine (7-Day Permanence Reconciliation)**:
  - Automates 7-day retrospective audits across trailing scored developments to enforce **Prong 3 (Irreversible Structural Permanence)**.
  - Automatically identifies whether past developments were stayed by emergency court injunctions, walked back by officials, or softened into standard speculative hype.
  - Generates an explicit **Reversion Adjustment Delta** strictly bounded to `+/-0.30%` per cycle.
- **Dedicated Weekly Hindsight UI Section**:
  - Full-width interactive card displaying active audit cycles, gross wire delta, net hindsight reversion, permanence retention rate, and comprehensive recorded reasoning.
  - **7-Day Prong 3 Audit Trail & Reversion Ledger**: Itemized list detailing each evaluated headline, its retrospective verdict (`AFFIRMED PERMANENT`, `PARTIAL REVERSION`, or `DISSOLVED`), delta adjustment, and explicit recorded justification.
  - Visual audit pills (`⚖`) in the day selector bar highlighting weekly audit milestones.
- **Cycle 1 Audit Record (Days 1–7)**:
  - Recorded first official Weekly Hindsight Audit for Day 7 (Cycle 1: Days 1–7), advancing baseline parity to 76.02% with a -0.10% reversion delta trimming premature speculative noise.

### Changed
- **Anti-Tampering Engine Integrity Lock v2.3.0**:
  - Updated `canonicalRules` in `engine_lock.json` with `weeklyHindsightAuditEnabled: true`, `weeklyHindsightLookbackDays: 7`, and `weeklyHindsightMaxReversionDelta: 0.3`.
  - Checksum sealed to `39a6a9137185d5b3dc16b32cf555086142db02960b9163b277eaef8398b99866`.
  - Documented third Objectivity Audit log entry in `engine_lock.json`.

---

## [2.2.0] — 2026-11-20

### Added
- **8th Reality Sector — `[LAW]` (Legal & Constitutional Guardrails)**:
  - Monitors judicial review, constitutional limits on executive power, international tribunals (*ICJ*, *ICC*), and statutory guardrails holding against administrative overreach.
  - Balanced 8-category wire feed: `POL`, `ECON`, `TECH`, `SOC`, `GLOB`, `SCI`, `LAW`, and `MEME`.
  - Required daily minimum items increased to **16 items/day** (`minItemsPerSector >= 2`).
- **Interactive About Modal**:
  - Direct UI documentation detailing the origin of the index, the 75.0% PFA sovereign anchor, the 4-Prong Strict Scrutiny Gatekeeper, tier-1 citation standards, and cryptographic engine locking.
- **Interactive In-App Changelog**:
  - Modal added to the dashboard header to allow public auditing of engine changes directly from the interface.

### Changed
- **Full-Width Layout Rebalancing**:
  - Expanded the **4-Prong Strict Scrutiny Audit** and **Temporal Forecast** to span the full width of the page (`col-span-12`), eliminating horizontal compression and enhancing readability.
  - Rebalanced the Engine Codex and 9-Trope Echo Watchlist side-by-side (`col-span-6` each).
- **Anti-Tampering Engine Lock v2.2.0**:
  - Recalculated and locked `canonicalRules` SHA-256 hash to `7858df1cb28d0036454304a66952ceb29c7553c6b5ef726090fd920966cee309`.
  - Appended Objectivity Audit entry to `engine_lock.json`.

### Removed
- Removed the obsolete reset button from the top navigation bar.
- Removed obsolete `IMPORT JSON` and `EXPORT` functions, drop zone, and simulation handlers from the dashboard to enforce pure read-only public telemetry verification.

---

## [2.1.0] — 2026-11-20

### Added
- **7th Reality Sector — `[MEME]` (Pop & Internet Culture)**:
  - Tracks viral internet phenomena, box-office/entertainment inflection points, and cultural realignments.
  - Enforced bounded sub-cap of `+/- 0.15%` max delta per item.
  - Explicit rule: `MEME` sector events cannot trigger an uncapped `TCE` or `TFE`.
- **Anti-Tampering Engine Integrity Lock (`engine_lock.json`)**:
  - Mathematical SHA-256 seal protecting core rules (`standardDailyCap`, `pfaBaseline`, `memeSectorMaxItemDelta`, multipliers, required sectors, prongs).
  - Pre-flight automated CI check in `.github/workflows/daily-parity.yml` that halts pipeline execution on unauthorized rule drift.
  - Documented Objectivity Audit log protocol.

---

## [2.0.0] — 2026-11-20

### Added
- **100% Serverless Architecture**:
  - Replaced external VM infrastructure with GitHub Actions automated cron (`15:10 UTC` / 10:10 AM EST) and GitHub Pages deployment.
  - Zero-dependency ingestion engine (`update_parity.py`) using Python standard library.
  - Google Gemini API integration with automated Google Search grounding for real-time news retrieval.
- **Next-Gen Cyberpunk / Sci-Fi Command Terminal Dashboard**:
  - Pure CSS design system with deep midnight background (`#060810`), LCARS glowing accents (`#ffaa00`, `#00e5ff`, `#ff2e63`, `#00ff9d`).
  - Interactive SVG Trajectory Chart with area curves, hover tooltips, and Full Arc vs Post-PFA toggle.
  - Quick-navigation Day Selector Pills across all historic epochs.
  - Dynamic HTML5 Canvas Dispatch Share Card generator (1200x675 PNG).
  - JSON Import / Export modal with drag-and-drop.

---

## [1.0.0] — 2026-10-28 to 2026-11-16

### Added
- **Foundational Codex & Sovereignty Anchor**:
  - Defined **Epoch 0 (2016-05-28)**: The Harambe Incident at Cincinnati Zoo severing Prime timeline continuity (`100.0% -> 0.0%`).
  - Established **Picard's Final Act (PFA — 2026-10-28)**: Dynamic sovereign baseline reset (`+67.5%` applied) bridging the 7.5% trough to anchor reality at **75.0% (The Picard Standard)**.
  - Opened and consolidated the 14-day Correction Window through November 16, 2026.
- **The 4-Prong Strict Scrutiny Gatekeeper**:
  - Prong 1: The 2014 Test (Baseline Survival Filter).
  - Prong 2: Causal Independence (No Double-Counting).
  - Prong 3: Irreversible Structural Permanence.
  - Prong 4: Multi-Outlet Empirical Verification.
- **Scoring Rules & 6 Original Sectors**:
  - Standard daily cap: `+/- 0.5%`.
  - 1.5x Cascading Nonsense Policy Multiplier.
  - 6 initial sectors: `POL`, `ECON`, `TECH`, `SOC`, `GLOB`, `SCI`.
