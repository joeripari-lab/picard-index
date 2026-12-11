#!/usr/bin/env python3
"""
The Picard Index — Autonomous Telemetry Engine & Deterministic Schema Validator (v2.4.0)
8-Sector Aggregator with Anti-Tampering Engine Lock, Domain Allowlist, and Scrutiny Enforcement.
"""

import datetime
import hashlib
import json
import os
import re
import sys
import tempfile
import urllib.error
import urllib.parse
import urllib.request

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
TELEMETRY_PATH = os.path.join(BASE_DIR, "telemetry.json")
ENGINE_LOCK_PATH = os.path.join(BASE_DIR, "engine_lock.json")
ENGINE_VERSION = "v2.9.1"
# Grounded search + weekly audit + 7-day history can take several minutes on one call.
GEMINI_TIMEOUT_SECONDS = 300
GROUNDING_REDIRECT_HOST = "vertexaisearch.cloud.google.com"
# Hard ceiling on Gemini calls per run (each one is billed), across all retries:
# 8 sector gathers x 2 attempts + up to 3 judge attempts, plus headroom.
MAX_GEMINI_CALLS_PER_RUN = 20
# Minimum spacing between Google News RSS requests (it rate-limits bursts).
RSS_MIN_INTERVAL_SECONDS = 1.5
# HTTP statuses that will not succeed on retry (auth, billing, quota): stop immediately.
NON_RETRYABLE_HTTP = {400, 401, 402, 403, 404, 429}
_gemini_calls_made = 0
# Set from canonicalRules.requireServedModelMatch at startup (a list so tests can toggle it).
REQUIRE_SERVED_MODEL_MATCH = [True]
# Exit code meaning "already caught up to today": the workflow's catch-up loop stops on it.
EXIT_CAUGHT_UP = 3
EVENT_TYPE_ALIASES = {
    "TCE": "TCE",
    "TEMPORAL_CONVERGENCE_EVENT": "TCE",
    "TFE": "TFE",
    "TEMPORAL_FRACTURE_EVENT": "TFE",
}


def compute_prompt_template_sha256(canonical_rules: dict) -> str:
    """Computes a deterministic SHA-256 hash of the judge prompt (both audit modes) and every sector's
    gather prompt, so changing how evidence is gathered is as visible as changing how it is judged."""
    daily_prompt = build_system_rules_prompt(canonical_rules, is_weekly_audit=False, target_day=1)
    weekly_prompt = build_system_rules_prompt(canonical_rules, is_weekly_audit=True, target_day=7)
    gather_prompts = "\n".join(
        build_gather_prompt(canonical_rules, sector, "START", "END", "TODAY")
        for sector in canonical_rules.get("requiredSectors", [])
    )
    combined = f"DAILY:\n{daily_prompt}\n---\nWEEKLY:\n{weekly_prompt}\n---\nGATHER:\n{gather_prompts}"
    return hashlib.sha256(combined.encode("utf-8")).hexdigest()


def verify_engine_lock(lock_path: str) -> dict:
    """Verifies SHA-256 integrity of canonical rules and prompt template to prevent tampering."""
    if not os.path.exists(lock_path):
        raise FileNotFoundError(f"Engine lock file missing: {lock_path}")

    with open(lock_path, "r", encoding="utf-8") as f:
        lock_data = json.load(f)

    canonical_rules = lock_data.get("canonicalRules")
    if not canonical_rules:
        raise ValueError("engine_lock.json missing 'canonicalRules' mapping.")

    computed_sha = hashlib.sha256(
        json.dumps(canonical_rules, sort_keys=True).encode("utf-8")
    ).hexdigest()

    expected_sha = lock_data.get("engineSha256")
    if computed_sha != expected_sha:
        raise RuntimeError(
            f"ENGINE LOCK INTEGRITY VIOLATION! Canonical rules have been altered.\n"
            f"Expected SHA: {expected_sha}\n"
            f"Computed SHA: {computed_sha}\n"
            f"Must log an Objectivity Audit entry and update engineSha256 to proceed."
        )

    expected_prompt_sha = lock_data.get("promptTemplateSha256")
    if expected_prompt_sha:
        computed_prompt_sha = compute_prompt_template_sha256(canonical_rules)
        if computed_prompt_sha != expected_prompt_sha:
            raise RuntimeError(
                f"PROMPT TEMPLATE INTEGRITY VIOLATION! System prompt wording was altered.\n"
                f"Expected Prompt SHA: {expected_prompt_sha}\n"
                f"Computed Prompt SHA: {computed_prompt_sha}\n"
                f"Must log an Objectivity Audit entry and update promptTemplateSha256 to proceed."
            )

    print(f"Anti-Tampering Engine Lock verified. Checksum: {computed_sha[:16]}...")
    return canonical_rules


def build_system_rules_prompt(rules: dict, is_weekly_audit: bool = False, target_day: int = 1) -> str:
    pfa_base = rules.get("pfaBaseline", 75.0)
    daily_cap = rules.get("standardDailyCap", 0.5)
    item_cap = rules.get("maxStandardItemDelta", 0.25)
    meme_cap = rules.get("memeSectorMaxItemDelta", 0.15)
    meme_net_cap = rules.get("memeSectorMaxNetDelta", 0.20)
    mult = rules.get("cascadingNonsenseMultiplier", 1.5)
    tce_days = rules.get("tceWindowDays", 7)
    tce_mult = rules.get("tceWindowMultiplier", 1.25)
    tce_pos_cap = rules.get("tceWindowDailyPositiveCap", 0.63)
    rev_cap = rules.get("weeklyHindsightMaxReversionDelta", 0.30)
    allowed_domains = ", ".join(rules.get("allowedSourceDomains", []))
    allowed_meme_domains = ", ".join(_allowlist_for("MEME", rules))
    tce_lo, tce_hi = rules.get("eventDeltaRanges", {}).get("TCE", [2.0, 5.0])
    tfe_hi, tfe_lo = rules.get("eventDeltaRanges", {}).get("TFE", [-15.0, -3.0])
    min_event_sources = rules.get("eventMinIndependentSources", 2)

    weekly_instructions = ""
    if is_weekly_audit:
        weekly_instructions = f"""
--- WEEKLY HINDSIGHT AUDIT (CANONICAL ENGINE LOCK {ENGINE_VERSION}) ---
Day {target_day} marks a 7-day Weekly Hindsight Audit milestone (Cycle {target_day // 7})!
In addition to daily wire ingestion, you MUST perform a retrospective audit of structural events (excluding MEME) scored across the trailing 7 days (Days {target_day - 6} to {target_day - 1}).
Audit ONLY the items listed under PREVIOUSLY SCORED ITEMS in the user message. Each auditedItems entry must copy its originalDay, sector, headline and originalDelta from that list.
Identify whether any previously scored developments have since been stayed by courts, walked back by officials, debunked, or failed Prong 3 (Irreversible Structural Permanence) in hindsight.
You must populate the "weeklyHindsight" object:
  "cycle": {target_day // 7},
  "auditedDaysRange": "Day {target_day - 6} – Day {target_day}",
  "auditDate": "<YYYY-MM-DD>",
  "status": "REVERSION_APPLIED" or "AFFIRMED_PERMANENT",
  "reversionDelta": <float between -{rev_cap} and +{rev_cap}: negative if past gains were premature/dissolved, positive if structural permanence accelerated>,
  "auditedItems": [
    {{
      "originalDay": <integer>,
      "sector": "<SECTOR>",
      "headline": "<headline>",
      "originalDelta": <float>,
      "verdict": "AFFIRMED_PERMANENT" | "PARTIAL_REVERSION" | "DISSOLVED",
      "adjustment": <float>,
      "reasoning": "<explicit detailed reasoning explaining why Prong 3 held up or failed in 7-day hindsight>"
    }}
  ],
  "reasoning": "<comprehensive multi-sentence retrospective analysis evaluating whether the combined parity shift holds true over the 7-day macro window>"
"""

    return f"""You are the autonomous telemetry engine for The Picard Index (Temporal Parity & Reality Audit).
Your role is to evaluate the CANDIDATE ARTICLES that Python gathered from Google Search for the past 24 hours, judge them under strict temporal audit rules, and produce the next day's telemetry entry in valid JSON format.

--- CANONICAL ENGINE RULES (LOCKED {ENGINE_VERSION}) ---
- Sovereign Anchor: Picard's Final Act (PFA) on 2026-10-28 set a non-repeatable dynamic sovereign baseline at {pfa_base}%.
- Baseline Waterline: {pfa_base}%.
- Standard daily cap: Net daily delta is strictly capped between -{daily_cap}% and +{daily_cap}%. Individual standard sector items are capped at +/-{item_cap}%. Low signal days hold at 0.0% (Noise Floor).
- {tce_days}-Day TCE Convergence Window: A cleared Temporal Convergence Event (TCE) opens a {tce_days}-day window applying a {tce_mult}x multiplier (enforced by Python) to corresponding positive realignment items in matching structural sectors (positive daily cap +{tce_pos_cap}%, MEME excluded). Does NOT apply to TFEs.
- 1.5x Cascading Nonsense Policy Multiplier: Contradictory policies receive a {mult}x negative drag (-0.25% to -0.75% base) if cleared by Strict Scrutiny.
- Weekly Hindsight Audit: 7-day retrospective permanence reconciliation bounded to +/-{rev_cap}% (applies to the 7 structural sectors; MEME is ephemeral and excluded).
{weekly_instructions}
--- 4-PRONG STRICT SCRUTINY GATEKEEPER ---
Any candidate attempting to bypass the +/-{daily_cap}% daily cap (Temporal Convergence Event "TCE" +{tce_lo}% to +{tce_hi}%, or Temporal Fracture Event "TFE" {tfe_lo}% to {tfe_hi}%) MUST CLEAR ALL FOUR PRONGS. Failing even one prong downgrades the event to capped daily scoring (<= +/-{daily_cap}%) or 0.0%.
A TCE/TFE day must also name the single triggering structural sector ("eventSector", never MEME), your judged magnitude ("eventDelta", which Python clamps to the locked range), and at least {min_event_sources} "eventSourceIds" (candidateIds from different outlets) confirming it. Otherwise Python downgrades it to a STANDARD_DAY:
1. Prong 1 — The 2014 Test (Baseline Survival Filter): Would this qualify as normal constitutional governance, routine election turnover, standard court procedure, or ordinary market fluctuation in 2014? If yes -> automatic 0.0% (no bonus points for baseline survival; no panic multiplier for routine political friction). NOTE: MEME is EXEMPT from Prong 1 because meme/internet culture is inherently fickle and 2014 memes are not valid today.
2. Prong 2 — Causal Independence (No Double-Counting): Is this an independent structural catalyst or rupture, or merely a predictable second-order reaction to an already-scored event?
3. Prong 3 — Irreversible Structural Permanence: Does it enact binding law, permanent structural reform, or irreversible systemic fallout—rather than a committee vote, PR pledge, temporary executive order, or 24-hour outrage cycle?
4. Prong 4 — Multi-Outlet Empirical Verification: Confirmed across 2+ independent major neutral tier-1 outlets with measurable real-world impact.

--- 8-SECTOR NEUTRAL WIRE & CULTURE AGGREGATOR ---
Score at least 2 candidates per sector where at least 2 exist (all of them if fewer). Candidates come only from the verified domain allowlists:
- Structural Sectors (POL, ECON, TECH, SOC, GLOB, SCI, LAW) allowed domains: {allowed_domains}
- MEME Sector (Pop & Internet Culture — well-regulated wildcard driven by timeline vibes):
  - Exempt from Prong 1 (2014 Test). Score positive vibes (+0.01 to +{meme_cap}) for unifying cultural moments/milestones, negative vibes (-0.01 to -{meme_cap}) for toxic slop/dystopian absurdity, or 0.0 for fleeting noise.
  - SUB-CAPS: Each MEME item delta is strictly bounded to +/-{meme_cap}%, and total MEME net contribution is bounded to +/-{meme_net_cap}%. MEME events CANNOT trigger a TCE or TFE.
  - MEME allowed domains: {allowed_meme_domains}

--- SOURCE INTEGRITY (ENFORCED BY PYTHON) ---
- You may score ONLY articles from the CANDIDATE ARTICLES list in the user message. Python found each one through Google Search and attached its source from Google's own search records.
- Reference each scored article by its "candidateId". Never write URLs; Python fills in the source from the candidateId.
- An item with an unknown candidateId scores 0. Each candidate may be scored once.
- Candidates already scored in the trailing window (PREVIOUSLY SCORED ITEMS) were removed before you see the list (Prong 2: no double-counting); do not score follow-up coverage of those developments either.
- If a sector has no candidates, omit it; Python records it as having no verified coverage.

--- REQUIRED JSON OUTPUT SCHEMA ---
Output ONLY a single valid JSON object representing the new log entry with EXACTLY these fields:
{{
  "day": <integer: next day number>,
  "date": "<YYYY-MM-DD: date of target day>",
  "label": "<UPPERCASE SHORT SUMMARY: e.g. DAY N: TOP TOPIC & TOP TOPIC>",
  "eventType": "STANDARD_DAY" | "TCE" | "TFE",
  "eventSector": <null, or the triggering structural sector for a TCE/TFE>,
  "eventDelta": <null, or float: your judged TCE/TFE magnitude>,
  "eventSourceIds": [<empty, or {min_event_sources}+ candidateIds from different outlets confirming the TCE/TFE>],
  "strictScrutiny": {{
    "prong1_2014TestPassed": false,
    "prong2_causalIndependence": false,
    "prong3_irreversiblePermanence": false,
    "prong4_multiOutletVerified": false
  }},
  "previous": <float: previous day parity>,
  "current": <float: previous + delta, rounded to 2 decimals>,
  "delta": <float: net delta clamped to [-{daily_cap}, +{daily_cap}] unless all 4 strictScrutiny prongs are true>,
  "rawDelta": <float: sum of sectorFeed deltas>,
  "capped": <boolean: true if rawDelta exceeded cap and was clamped>,
  "capLimit": {daily_cap},
  "echoes": [<array of string echo watchlist triggers if applicable>],
  "realignment": [<array of positive items: "+X.XX% [SECTOR] Headline — (Source: Wire)">],
  "anomalies": [<array of negative items: "-X.XX% [SECTOR] Headline — (Source: Wire)">],
  "sectorFeed": [
    {{ "candidateId": "<id from CANDIDATE ARTICLES, e.g. POL-1>", "sector": "<that candidate's sector>", "delta": <float; MEME items between -{meme_cap} and +{meme_cap}>, "headline": "<the candidate's headline>" }}
  ],
  "skepticAudit": "<text: detailed strict scrutiny analysis explaining why events passed or failed prongs>",
  "forecast": "<text: concise synthesis and outlook relative to the {pfa_base}% Picard Standard baseline>",
  "weeklyHindsight": <null or object with cycle, auditedDaysRange, auditDate, status, reversionDelta, auditedItems, reasoning>
}}
"""


def load_telemetry(path: str) -> dict:
    if not os.path.exists(path):
        raise FileNotFoundError(f"Telemetry file not found at {path}")
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)


def atomic_save_telemetry(path: str, data: dict):
    dir_name = os.path.dirname(path)
    tmp_file = tempfile.NamedTemporaryFile("w", dir=dir_name, delete=False, encoding="utf-8")
    try:
        json.dump(data, tmp_file, indent=2, ensure_ascii=False)
        tmp_file.write("\n")
        tmp_file.flush()
        os.fsync(tmp_file.fileno())
        tmp_file.close()
        os.replace(tmp_file.name, path)
    except Exception:
        if os.path.exists(tmp_file.name):
            os.remove(tmp_file.name)
        raise


def extract_grounding_info(candidate: dict) -> dict:
    """Extracts web URIs, titles, and URI->title mapping from Gemini groundingMetadata.groundingChunks."""
    chunks = candidate.get("groundingMetadata", {}).get("groundingChunks", [])
    uris = set()
    titles = set()
    uri_to_title = {}
    chunk_uris = [((c.get("web") or {}).get("uri") or "").strip() or None for c in chunks]
    supports = []
    for sup in candidate.get("groundingMetadata", {}).get("groundingSupports", []) or []:
        seg_text = ((sup.get("segment") or {}).get("text") or "")
        idxs = [i for i in sup.get("groundingChunkIndices", []) or [] if isinstance(i, int) and 0 <= i < len(chunk_uris)]
        linked = [chunk_uris[i] for i in idxs if chunk_uris[i]]
        if seg_text and linked:
            supports.append({"text": seg_text, "uris": linked})
    for chunk in chunks:
        web = chunk.get("web", {})
        uri = (web.get("uri") or "").strip()
        title = (web.get("title") or "").strip().lower()
        if uri:
            uris.add(uri)
        if title:
            titles.add(title)
        if uri and title:
            uri_to_title[uri] = title
    return {"uris": uris, "titles": titles, "uri_to_title": uri_to_title, "supports": supports}


def _parse_json_lenient(text_content: str) -> dict:
    clean_json = text_content.strip()
    if clean_json.startswith("```"):
        clean_json = re.sub(r"^```(?:json)?\s*", "", clean_json)
        clean_json = re.sub(r"\s*```$", "", clean_json)

    candidates = [clean_json]
    match = re.search(r"\{[\s\S]*\}", text_content)
    if match:
        candidates.append(match.group(0))

    last_err = None
    for cand in candidates:
        for attempt_str in (cand, re.sub(r",\s*([}\]])", r"\1", cand)):
            try:
                return json.loads(attempt_str)
            except json.JSONDecodeError as e:
                last_err = e
    raise last_err


class GeminiBudgetExhausted(RuntimeError):
    """Raised when the per-run Gemini call budget is used up."""


class GeminiFatalError(RuntimeError):
    """Raised for errors a retry cannot fix (billing, auth, quota, bad request)."""


def gemini_generate(
    api_key: str,
    model: str,
    prompt: str,
    *,
    system_instruction: str | None = None,
    search: bool = False,
    json_mode: bool = False,
    temperature: float = 0.0,
) -> tuple[str, dict]:
    """One Gemini generateContent call. Returns (response text, grounding info).
    The API key travels in a header, not the URL."""
    global _gemini_calls_made
    url = f"https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent"
    generation_config = {"temperature": temperature}
    if json_mode:
        # Only valid without the googleSearch tool.
        generation_config["responseMimeType"] = "application/json"
    payload = {
        "contents": [{"role": "user", "parts": [{"text": prompt}]}],
        "generationConfig": generation_config,
    }
    if system_instruction:
        payload["systemInstruction"] = {"parts": [{"text": system_instruction}]}
    if search:
        payload["tools"] = [{"googleSearch": {}}]

    req = urllib.request.Request(
        url,
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json", "x-goog-api-key": api_key},
    )
    if _gemini_calls_made >= MAX_GEMINI_CALLS_PER_RUN:
        raise GeminiBudgetExhausted(f"Per-run budget of {MAX_GEMINI_CALLS_PER_RUN} Gemini calls reached.")
    _gemini_calls_made += 1
    with urllib.request.urlopen(req, timeout=GEMINI_TIMEOUT_SECONDS) as resp:
        result = json.loads(resp.read().decode("utf-8"))

    try:
        candidate = result["candidates"][0]
        parts = candidate["content"]["parts"]
        text = "".join(p.get("text", "") for p in parts if isinstance(p, dict))
    except (KeyError, IndexError) as e:
        raise ValueError(f"Malformed Gemini API response: {json.dumps(result)[:500]}") from e
    if not text.strip():
        raise ValueError("Empty text content in Gemini response")

    served = result.get("modelVersion") or model
    if REQUIRE_SERVED_MODEL_MATCH[0] and not served_model_matches(model, served):
        raise GeminiFatalError(
            f"Gemini served '{served}' for a request to the locked model '{model}'. The provider has rerouted the "
            f"model name, which would silently change the judge. Update judgeModel in engine_lock.json via an "
            f"Objectivity Audit."
        )
    info = extract_grounding_info(candidate)
    info["modelVersion"] = served
    return text, info


def served_model_matches(requested: str, served: str) -> bool:
    """True when the model that answered is the one requested (allowing a revision suffix such as '-001' or a
    date), not a different model behind the same name."""
    requested, served = requested.strip().lower(), served.strip().lower()
    if served == requested:
        return True
    if not served.startswith(requested + "-"):
        return False
    suffix = served[len(requested):]
    return bool(re.fullmatch(r"-(\d{3}|\d{2}-\d{4}|\d{4}-\d{2}-\d{2}|latest)", suffix))


def call_gemini_with_retries(label: str, temperatures: list[float], attempt_fn):
    """Runs attempt_fn(temperature) until it returns a value. Retries transient failures (timeouts, bad JSON,
    empty answers, or attempt_fn returning None); stops at once on billing/auth/quota errors or budget exhaustion.
    Returns None if every attempt came back empty or failed transiently."""
    for temp in temperatures:
        try:
            print(f"  [{label}] Gemini call (temperature={temp})...")
            result = attempt_fn(temp)
            if result is not None:
                return result
            print(f"  [{label}] attempt produced nothing usable; retrying.", file=sys.stderr)
        except urllib.error.HTTPError as e:
            body = e.read().decode("utf-8", errors="replace")
            err = f"HTTP {e.code}: {body[:400]}"
            if e.code in NON_RETRYABLE_HTTP:
                hint = {
                    402: "Gemini prepaid credits are depleted: top up billing in Google AI Studio.",
                    429: "Gemini quota or rate limit exhausted.",
                    401: "Gemini API key rejected.",
                    403: "Gemini API key lacks permission for this model.",
                }.get(e.code, "Request rejected by the Gemini API.")
                raise GeminiFatalError(f"{hint} Not retrying. {err}") from e
            print(f"  [{label}] Warning: {err}", file=sys.stderr)
        except (json.JSONDecodeError, ValueError, TimeoutError, urllib.error.URLError, ConnectionError) as e:
            print(f"  [{label}] Warning: {type(e).__name__}: {e}", file=sys.stderr)
    return None


# --- Stage 1: gather real articles (search only, no judging) -----------------------------------------------

SECTOR_DESCRIPTIONS = {
    "POL": "political and executive governance: legislatures, executives, elections, government policy",
    "ECON": "economics and markets: central banks, inflation, trade, employment, major company results",
    "TECH": "technology and AI: AI, semiconductors, cybersecurity, major platform and infrastructure news",
    "SOC": "society and culture: public health, education, labor, civil society, demographics",
    "GLOB": "global and geopolitical affairs: diplomacy, conflicts, alliances, international agreements",
    "SCI": "science and environment: research results, space missions, climate, energy, ecology",
    "LAW": "law and constitutional guardrails: court rulings, judicial review, international tribunals, rule of law",
    "MEME": "pop and internet culture: viral trends, entertainment and box office milestones, online culture",
}


def build_gather_prompt(rules: dict, sector: str, start_date: str, end_date: str, today: str) -> str:
    per_sector = int(rules.get("gatherArticlesPerSector", 4))
    domains = ", ".join(_allowlist_for(sector, rules))
    return f"""Today's date is {today}. These dates are in the past, after your training data, so you cannot know this news without searching: you MUST run Google Search before answering.
Use Google Search to find up to {per_sector} distinct news articles published between {start_date} and {end_date} about {SECTOR_DESCRIPTIONS[sector]}.
Only use articles from these outlets: {domains}.
Answer with one line per article, in exactly this form and nothing else:
<headline as published> | <outlet domain>
Do not write URLs, commentary, or numbering. Skip articles outside the date range. If you find none, answer NONE."""


def parse_gather_lines(text: str) -> list[tuple[str, str]]:
    """Parses '<headline> | <outlet>' lines from a gather answer."""
    out = []
    for raw_line in text.splitlines():
        line = raw_line.strip().strip("-*• ").strip()
        if not line or line.upper() == "NONE":
            continue
        if " | " in line:
            headline, outlet = (p.strip() for p in line.rsplit(" | ", 1))
        else:
            headline, outlet = line, ""
        if len(headline) >= 12:
            out.append((headline, outlet))
    return out


def candidates_from_gather(text: str, info: dict, sector: str, rules: dict,
                           exclude: set[str]) -> tuple[list[dict], list[tuple[str, str]]]:
    """Turns a gather answer into candidate articles. A line's source comes from Gemini's groundingSupports
    (Google's own attribution of that line to search results), never from text the model wrote.
    Returns (grounded candidates, lines that had no usable attribution) so the latter can be verified independently."""
    allowlist = _allowlist_for(sector, rules)
    used = set(exclude)
    out, leftover = [], []
    for headline, outlet in parse_gather_lines(text):
        found = False
        for uri in attributed_source_uris({"headline": headline}, info):
            resolved = info.get("redirects", {}).get(uri) or uri
            host = urllib.parse.urlparse(resolved).netloc
            if host.lower() == GROUNDING_REDIRECT_HOST:
                host = info.get("uri_to_title", {}).get(uri, "")
            norm = normalize_url(resolved)
            if not _domain_matches(host, allowlist) or norm in used:
                continue
            used.add(norm)
            bare = host.lower().split(":")[0]
            out.append({"sector": sector, "headline": headline, "url": resolved,
                        "outlet": bare[4:] if bare.startswith("www.") else bare, "verifiedVia": "groundingSupports"})
            found = True
            break
        if not found:
            leftover.append((headline, outlet))
    return out, leftover


# --- Independent headline verification (Google News RSS) ------------------------------------------------------
# Gemini often searches but omits its search records (groundingChunks) from the response. Those headlines are
# checked independently: an exact-phrase Google News search must return an article whose title matches, from an
# allowlisted outlet, published inside the date window. Nothing the model wrote is trusted without that match.

GOOGLE_NEWS_RSS = "https://news.google.com/rss/search?q={q}&hl=en-US&gl=US&ceid=US:en"
_rss_last_call = [0.0]


def _fetch_news_rss(query: str) -> list[dict]:
    import time
    import xml.etree.ElementTree as ET

    url = GOOGLE_NEWS_RSS.format(q=urllib.parse.quote(query))
    req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0 (PicardIndexVerifier)"})
    for backoff in (0, 6, 20):
        if backoff:
            time.sleep(backoff)
        wait = RSS_MIN_INTERVAL_SECONDS - (time.monotonic() - _rss_last_call[0])
        if wait > 0:
            time.sleep(wait)
        _rss_last_call[0] = time.monotonic()
        try:
            with urllib.request.urlopen(req, timeout=20) as resp:
                root = ET.fromstring(resp.read())
            items = []
            for it in root.findall(".//item"):
                src = it.find("source")
                items.append({
                    "title": it.findtext("title") or "",
                    "link": it.findtext("link") or "",
                    "pubDate": it.findtext("pubDate") or "",
                    "sourceUrl": src.get("url", "") if src is not None else "",
                })
            return items
        except urllib.error.HTTPError as e:
            if e.code not in (429, 500, 502, 503):
                print(f"  Warning: Google News RSS HTTP {e.code}", file=sys.stderr)
                return []
        except Exception as e:
            print(f"  Warning: Google News RSS error: {e}", file=sys.stderr)
            return []
    print("  Warning: Google News RSS kept rate-limiting; skipping this headline.", file=sys.stderr)
    return []


def match_news_item(headline: str, items: list[dict], sector: str, rules: dict, start: str, end: str) -> dict | None:
    """Pure matching step (no network): first RSS item whose title matches the headline, from an allowlisted
    outlet, published within the window (plus slack)."""
    import difflib
    import email.utils

    allowlist = _allowlist_for(sector, rules)
    min_ratio = float(rules.get("headlineMatchMinRatio", 0.9))
    slack = datetime.timedelta(days=int(rules.get("publishedWindowSlackDays", 1)))
    lo = datetime.date.fromisoformat(start) - slack
    hi = datetime.date.fromisoformat(end) + slack
    want = _norm_text(headline)
    for it in items:
        title = it["title"].rsplit(" - ", 1)[0] if " - " in it["title"] else it["title"]
        if difflib.SequenceMatcher(None, _norm_text(title), want).ratio() < min_ratio:
            continue
        host = urllib.parse.urlparse(it["sourceUrl"]).netloc.lower()
        if not _domain_matches(host, allowlist) or not it["link"]:
            continue
        try:
            published = email.utils.parsedate_to_datetime(it["pubDate"]).date()
        except (TypeError, ValueError):
            continue
        if not (lo <= published <= hi):
            continue
        bare = host[4:] if host.startswith("www.") else host
        return {"sector": sector, "headline": title.strip(), "url": it["link"], "outlet": bare,
                "publishedAt": published.isoformat(), "verifiedVia": "googleNewsRss"}
    return None


def gather_sector(api_key: str, model: str, rules: dict, sector: str, start: str, end: str,
                  exclude: set[str]) -> tuple[list[dict], list[tuple[str, str]], dict]:
    today = datetime.datetime.now(datetime.timezone.utc).date().isoformat()
    prompt = build_gather_prompt(rules, sector, start, end, today)
    attempts = int(rules.get("gatherAttemptsPerSector", 2))
    last_info = {"uris": set(), "titles": set(), "uri_to_title": {}, "supports": []}

    def attempt(temp):
        nonlocal last_info
        text, info = gemini_generate(api_key, model, prompt, search=True, temperature=temp)
        resolve_grounding_index(info)
        last_info = info
        cands, leftover = candidates_from_gather(text, info, sector, rules, exclude)
        print(f"  [{sector}] {len(info.get('uris', []))} search records, {len(cands)} grounded articles, "
              f"{len(leftover)} headlines to verify independently.")
        if not cands and not leftover:
            print(f"  [{sector}] no articles returned (answer began: {' '.join(text.split())[:80]!r}).", file=sys.stderr)
            return None
        return cands, leftover

    temps = [round(0.0 + 0.3 * i, 2) for i in range(attempts)]
    result = call_gemini_with_retries(sector, temps, attempt)
    cands, leftover = result if result else ([], [])
    return cands, leftover, last_info


def merge_grounding(infos: list[dict]) -> dict:
    merged = {"uris": set(), "titles": set(), "uri_to_title": {}, "redirects": {},
              "resolvedUrls": set(), "resolvedDomains": set(), "supports": [], "verifiedSources": {}}
    for info in infos:
        for key in ("uris", "titles", "resolvedUrls", "resolvedDomains"):
            merged[key] |= set(info.get(key, set()))
        merged["uri_to_title"].update(info.get("uri_to_title", {}))
        merged["redirects"].update(info.get("redirects", {}))
        merged["supports"].extend(info.get("supports", []))
        merged["verifiedSources"].update(info.get("verifiedSources", {}))
    return merged


def gather_all_candidates(api_key: str, model: str, rules: dict, start: str, end: str,
                          exclude: set[str]) -> tuple[list[dict], dict]:
    """Runs one search-only gather per sector (4 at a time), independently verifies headlines that lacked
    Gemini search records, and numbers the results as candidateIds."""
    from concurrent.futures import ThreadPoolExecutor

    sectors = rules.get("requiredSectors", list(SECTOR_DESCRIPTIONS))
    per_sector = int(rules.get("gatherArticlesPerSector", 4))
    with ThreadPoolExecutor(max_workers=4) as pool:
        results = list(pool.map(lambda s: gather_sector(api_key, model, rules, s, start, end, exclude), sectors))

    candidates, infos, seen = [], [], set(exclude)
    rss_checked = rss_ok = 0
    verified_sources = {}
    for sector, (cands, leftover, info) in zip(sectors, results):
        infos.append(info)
        kept = []
        for c in cands:
            norm = normalize_url(c["url"])
            if norm not in seen and len(kept) < per_sector:
                seen.add(norm)
                kept.append(c)
        # Sequential (rate-limited) independent verification of headlines without search records.
        for headline, _outlet in leftover:
            if len(kept) >= per_sector:
                break
            rss_checked += 1
            match = match_news_item(headline, _fetch_news_rss(f'"{headline}"'), sector, rules, start, end)
            if not match:
                print(f"  [{sector}] not independently verified: {headline[:90]!r}")
                continue
            norm = normalize_url(match["url"])
            if norm in seen:
                continue
            seen.add(norm)
            verified_sources[norm] = match["outlet"]
            kept.append(match)
            rss_ok += 1
        for n, c in enumerate(kept, 1):
            c["candidateId"] = f"{sector}-{n}"
        candidates.extend(kept)

    print(f"Independent verification: {rss_ok}/{rss_checked} headlines confirmed via Google News.")
    merged = merge_grounding(infos)
    merged["verifiedSources"].update(verified_sources)
    return candidates, merged


def apply_candidate_ids(entry: dict, candidates: list[dict], rules: dict) -> None:
    """Fills each judged item's source from its candidateId. Unknown ids get no source (and are zeroed by the
    validator). Sectors with no judged items get a zero placeholder so the 8-sector feed stays complete."""
    by_id = {c["candidateId"]: c for c in candidates}
    feed = []
    for item in entry.get("sectorFeed") or []:
        if not isinstance(item, dict):
            continue
        c = by_id.get(str(item.get("candidateId", "")).strip())
        if c:
            item["sector"] = c["sector"]
            item["sourceUrl"] = c["url"]
            item["source"] = c["outlet"]
            item["headline"] = item.get("headline") or c["headline"]
        else:
            item["sourceUrl"] = ""
            item["source"] = item.get("source") or "unknown"
        feed.append(item)
    present = {i.get("sector") for i in feed}
    for sector in rules.get("requiredSectors", []):
        if sector not in present:
            feed.append({"sector": sector, "delta": 0.0, "candidateId": None, "source": None, "sourceUrl": "",
                         "headline": "No verified coverage found in today's search"})
    entry["sectorFeed"] = feed
    entry["eventSourceUrls"] = [by_id[i]["url"] for i in (entry.get("eventSourceIds") or []) if i in by_id]


def _domain_matches(host: str, allowlist: list[str]) -> bool:
    if not host:
        return False
    clean_host = host.lower().split(":")[0]
    if clean_host.startswith("www."):
        clean_host = clean_host[4:]
    return any(clean_host == d or clean_host.endswith("." + d) for d in allowlist)


def _resolve_grounding_redirect(url: str) -> str:
    """Resolves Google Vertex AI grounding redirect URLs to their final destination URL."""
    req = urllib.request.Request(url, method="HEAD", headers={"User-Agent": "PicardIndexVerifier/2.5"})
    try:
        with urllib.request.urlopen(req, timeout=8) as resp:
            return resp.geturl() or url
    except urllib.error.HTTPError as e:
        # Even if the destination site returns 403/405 to HEAD, e.geturl() holds the final redirected URL.
        final_url = e.geturl()
        if final_url and "vertexaisearch.cloud.google.com" not in final_url:
            return final_url
        return url
    except Exception:
        return url


def normalize_url(url: str) -> str:
    """Normalizes a URL for identity comparison: lowercase host without www/port, path without trailing slash.
    Query strings and fragments are dropped."""
    parsed = urllib.parse.urlparse((url or "").strip())
    host = parsed.netloc.lower().split(":")[0]
    if host.startswith("www."):
        host = host[4:]
    path = parsed.path.rstrip("/")
    return f"{host}{path}"


def resolve_grounding_index(grounding_info: dict) -> dict:
    """Resolves every grounding redirect URI to its publisher URL (network, concurrent) and builds the
    set of normalized URLs the model actually retrieved. Mutates and returns grounding_info."""
    from concurrent.futures import ThreadPoolExecutor

    uris = sorted(grounding_info.get("uris", set()))
    redirect_uris = [u for u in uris if urllib.parse.urlparse(u).netloc.lower() == GROUNDING_REDIRECT_HOST]
    redirects = {}
    if redirect_uris:
        with ThreadPoolExecutor(max_workers=8) as pool:
            for uri, resolved in zip(redirect_uris, pool.map(_resolve_grounding_redirect, redirect_uris)):
                redirects[uri] = resolved if resolved != uri else None
    grounding_info["redirects"] = redirects

    resolved_urls = set()
    resolved_domains = set()
    for uri in uris:
        final = redirects.get(uri, uri) if uri in redirects else uri
        if final:
            norm = normalize_url(final)
            resolved_urls.add(norm)
            host = norm.split("/")[0]
            if host:
                resolved_domains.add(host)
    for title in grounding_info.get("titles", set()):
        t = title.lower().strip()
        if t.startswith("www."):
            t = t[4:]
        if "." in t and " " not in t:
            resolved_domains.add(t)
    grounding_info["resolvedUrls"] = resolved_urls
    grounding_info["resolvedDomains"] = resolved_domains
    print(f"Grounding index: {len(uris)} search-result URIs, {len(resolved_urls)} resolved publisher URLs, {len(resolved_domains)} grounded domains.")
    return grounding_info


def _allowlist_for(sector: str, canonical_rules: dict) -> list[str]:
    standard = list(canonical_rules.get("allowedSourceDomains", []))
    if sector == "MEME":
        meme = list(canonical_rules.get("allowedMemeDomains", []))
        # Viral stories are mostly carried by the general wires, not entertainment trade press.
        if canonical_rules.get("memeAlsoAllowsStandardDomains", False):
            meme += [d for d in standard if d not in meme]
        return meme
    return standard


def _norm_text(text: str) -> str:
    text = (text or "").replace("\\", "").lower()
    text = re.sub(r"[\"'‘’“”]", "", text)
    return re.sub(r"\s+", " ", text).strip()


def attributed_source_uris(item: dict, grounding_info: dict | None) -> list[str]:
    """Search-result URIs that Gemini's groundingSupports link to this item's headline.
    This is Google's own attribution, so it does not depend on the model copying URLs correctly."""
    headline = _norm_text(re.sub(r"\s*\[[A-Z ]+ZEROED\]", "", item.get("headline") or ""))
    if len(headline) < 12:
        return []
    found = []
    for sup in (grounding_info or {}).get("supports", []):
        seg = _norm_text(sup["text"])
        if headline in seg or (len(seg) >= 20 and seg in headline):
            for uri in sup["uris"]:
                if uri not in found:
                    found.append(uri)
    return found


def _match_redirect_prefix(url: str, uris: set[str]) -> str | None:
    """A model-copied redirect URL that was truncated still identifies its search result if it is a long,
    unambiguous prefix of exactly one returned URI."""
    if len(url) < 80:
        return None
    hits = [u for u in uris if u.startswith(url)]
    return hits[0] if len(hits) == 1 else None


def _is_source_verified(
    item: dict, canonical_rules: dict, grounding_info: dict | None, taken: set[str] | None = None
) -> bool:
    """Verifies the model's cited sourceUrl; if that fails, falls back to the search result that Gemini's
    groundingSupports attribute to the item's headline (skipping sources already used, per `taken`).
    On fallback, sourceUrl is replaced with the attributed publisher URL."""
    if _verify_cited_url(item, canonical_rules, grounding_info):
        return True
    if not canonical_rules.get("requireGroundedSourceUrl", True) or not grounding_info:
        return False

    allowlist = _allowlist_for(item.get("sector"), canonical_rules)
    taken = taken or set()
    for uri in attributed_source_uris(item, grounding_info):
        resolved = grounding_info.get("redirects", {}).get(uri) or uri
        host = urllib.parse.urlparse(resolved).netloc
        if urllib.parse.urlparse(resolved).netloc.lower() == GROUNDING_REDIRECT_HOST:
            host = grounding_info.get("uri_to_title", {}).get(uri, "")
        if not _domain_matches(host, allowlist) or normalize_url(resolved) in taken:
            continue
        item["citedSourceUrl"] = item.get("sourceUrl")
        item["sourceUrl"] = resolved
        item["sourceAttribution"] = "groundingSupports"
        return True
    return False


def _verify_cited_url(item: dict, canonical_rules: dict, grounding_info: dict | None) -> bool:
    """An item is verified only if its sourceUrl (a) is on the sector's domain allowlist and
    (b) when requireGroundedSourceUrl is set, is a page the model actually retrieved via Google Search."""
    url = (item.get("sourceUrl") or "").strip()
    if not url:
        return False
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        return False

    allowlist = _allowlist_for(item.get("sector"), canonical_rules)
    require_grounded = bool(canonical_rules.get("requireGroundedSourceUrl", True))
    grounding_info = grounding_info or {}

    # The model cited a grounding redirect URI directly: it must be one of the returned search results.
    if parsed.netloc.lower() == GROUNDING_REDIRECT_HOST:
        if url not in grounding_info.get("uris", set()):
            url = _match_redirect_prefix(url, grounding_info.get("uris", set()))
            if not url:
                return False
        resolved = grounding_info.get("redirects", {}).get(url)
        if resolved:
            item["sourceUrl"] = resolved
            return _domain_matches(urllib.parse.urlparse(resolved).netloc, allowlist)
        return _domain_matches(grounding_info.get("uri_to_title", {}).get(url, ""), allowlist)

    # Independently verified via Google News: the stored link is a news.google.com article link; the outlet
    # it was verified against is what must be allowlisted.
    verified_outlet = grounding_info.get("verifiedSources", {}).get(normalize_url(url))
    if verified_outlet:
        return _domain_matches(verified_outlet, allowlist)

    if not _domain_matches(parsed.netloc, allowlist):
        return False

    if require_grounded:
        norm_url = normalize_url(url)
        if norm_url in grounding_info.get("resolvedUrls", set()):
            return True
        host = parsed.netloc.lower().split(":")[0]
        bare_host = host[4:] if host.startswith("www.") else host
        grounded_domains = grounding_info.get("resolvedDomains", set())
        if any(bare_host == gd or bare_host.endswith("." + gd) or gd.endswith("." + bare_host) for gd in grounded_domains):
            return True
        return False
    return True


def get_active_tce_window(logs: list[dict], target_day: int, canonical_rules: dict) -> dict | None:
    """
    Returns active 7-day TCE Convergence Window metadata if a TCE occurred within
    the trailing tceWindowDays and was not dissolved by a subsequent Weekly Hindsight Audit.
    TFEs never open a window.
    """
    window_days = int(canonical_rules.get("tceWindowDays", 7))
    matching_only = bool(canonical_rules.get("tceWindowMatchingSectorsOnly", True))
    excludes_meme = bool(canonical_rules.get("tceWindowExcludesMeme", True))
    structural_sectors = [
        s for s in canonical_rules.get("requiredSectors", ["POL", "ECON", "TECH", "SOC", "GLOB", "SCI", "LAW", "MEME"])
        if not (excludes_meme and s == "MEME")
    ]

    dissolved_days = set()
    for log in logs:
        wh = log.get("weeklyHindsight")
        if isinstance(wh, dict):
            for audited in wh.get("auditedItems", []):
                if audited.get("verdict") == "DISSOLVED" and "originalDay" in audited:
                    dissolved_days.add(int(audited["originalDay"]))

    for log in reversed(logs):
        log_day = int(log.get("day", -999))
        age = target_day - log_day
        if age <= 0 or age > window_days:
            continue
        if log.get("eventType") == "TCE" and log_day not in dissolved_days:
            if matching_only:
                sectors = sorted({
                    item.get("sector")
                    for item in log.get("sectorFeed", [])
                    if float(item.get("delta", 0.0)) > 0
                    and item.get("sector") in structural_sectors
                })
                if not sectors:
                    sectors = structural_sectors
            else:
                sectors = structural_sectors

            return {
                "active": True,
                "tceDay": log_day,
                "dayOfWindow": age,
                "remainingDays": window_days - age + 1,
                "matchingSectors": sectors,
            }
    return None


def validate_and_clamp_log_entry(
    entry: dict,
    previous_log: dict,
    canonical_rules: dict,
    grounding_info: dict | None = None,
    active_tce_window: dict | None = None,
    history_urls: set[str] | None = None,
) -> dict:
    required_keys = [
        "day", "date", "label", "eventType", "previous", "current",
        "delta", "rawDelta", "capped", "capLimit", "echoes",
        "realignment", "anomalies", "sectorFeed", "skepticAudit", "forecast",
    ]
    for key in required_keys:
        if key not in entry:
            raise ValueError(f"Missing required key in generated log entry: {key}")

    prev_current = float(previous_log["current"])
    entry["previous"] = prev_current
    entry["day"] = int(previous_log["day"]) + 1

    # Date progression check
    prev_date = datetime.date.fromisoformat(previous_log["date"])
    entry_date = datetime.date.fromisoformat(entry["date"])
    if entry_date <= prev_date:
        entry["date"] = (prev_date + datetime.timedelta(days=1)).isoformat()

    # 8-Sector Feed Validation
    sector_feed = entry.get("sectorFeed", [])
    required_sectors = set(canonical_rules.get("requiredSectors", ["POL", "ECON", "TECH", "SOC", "GLOB", "SCI", "LAW", "MEME"]))
    sectors_present = {item.get("sector") for item in sector_feed}

    if not required_sectors.issubset(sectors_present):
        missing = required_sectors - sectors_present
        raise ValueError(f"Sector feed missing required sectors: {missing}")

    # Enforce per-item caps, verify sourceUrl against domain allowlists, and apply TCE window multiplier
    meme_item_cap = float(canonical_rules.get("memeSectorMaxItemDelta", 0.15))
    meme_net_cap = float(canonical_rules.get("memeSectorMaxNetDelta", 0.20))
    std_item_cap = float(canonical_rules.get("maxStandardItemDelta", 0.25))
    tce_mult = float(canonical_rules.get("tceWindowMultiplier", 1.25))
    tce_active = bool(active_tce_window and active_tce_window.get("active"))
    tce_sectors = set(active_tce_window.get("matchingSectors", [])) if tce_active else set()
    tce_excludes_meme = bool(canonical_rules.get("tceWindowExcludesMeme", True))

    history_urls = history_urls or set()
    seen_today = set()
    verified_count = 0

    def _zero(item: dict, tag: str):
        item["delta"] = 0.0
        headline = item.get("headline", "")
        if tag not in headline:
            item["headline"] = f"{headline} {tag}".strip()

    for item in sector_feed:
        sector = item.get("sector")
        raw_val = float(item.get("delta", 0.0))
        if not _is_source_verified(item, canonical_rules, grounding_info, taken=history_urls | seen_today):
            print(f"  Zeroed [{sector}]: unverified sourceUrl={item.get('sourceUrl')!r}", file=sys.stderr)
            _zero(item, "[UNVERIFIED SOURCE ZEROED]")
            continue

        # Prong 2 (no double-counting): a source already scored in the trailing window, or twice today, scores 0.
        norm = normalize_url(item.get("sourceUrl", ""))
        if norm in history_urls or norm in seen_today:
            _zero(item, "[ALREADY SCORED ZEROED]")
            continue
        seen_today.add(norm)
        verified_count += 1

        cap = meme_item_cap if sector == "MEME" else std_item_cap
        clamped = round(max(-cap, min(cap, raw_val)), 2)

        if tce_active and clamped > 0 and sector in tce_sectors and not (tce_excludes_meme and sector == "MEME"):
            boosted = round(clamped * tce_mult, 2)
            max_boosted_item = round(std_item_cap * tce_mult, 2)
            item["delta"] = min(max_boosted_item, boosted)
        else:
            item["delta"] = clamped

    # Enforce MEME net sector cap (+/- 0.20% default)
    meme_items = [item for item in sector_feed if item.get("sector") == "MEME"]
    meme_sum = round(sum(float(item["delta"]) for item in meme_items), 2)
    if abs(meme_sum) > meme_net_cap and meme_sum != 0:
        scale = meme_net_cap / abs(meme_sum)
        for item in meme_items:
            item["delta"] = round(float(item["delta"]) * scale, 2)

    # Count items per sector
    min_items = int(canonical_rules.get("minItemsPerSector", 2))
    sector_counts = {}
    for item in sector_feed:
        s = item.get("sector")
        sector_counts[s] = sector_counts.get(s, 0) + 1

    for req_sec in required_sectors:
        if sector_counts.get(req_sec, 0) < min_items:
            print(f"Warning: Sector {req_sec} has fewer than {min_items} items (has {sector_counts.get(req_sec, 0)})")

    # Deterministic rawDelta summation and summary list reconstruction
    raw_delta = round(sum(float(item["delta"]) for item in sector_feed), 2)
    entry["realignment"] = [
        f"+{float(item['delta']):.2f}% [{item['sector']}] {item['headline']} — (Source: {item.get('source', 'Wire')})"
        for item in sector_feed
        if float(item["delta"]) > 0
    ]
    entry["anomalies"] = [
        f"{float(item['delta']):.2f}% [{item['sector']}] {item['headline']} — (Source: {item.get('source', 'Wire')})"
        for item in sector_feed
        if float(item["delta"]) < 0
    ]

    # Enforce 4-Prong Strict Scrutiny Gatekeeper via structured booleans
    scrutiny = entry.get("strictScrutiny") or {}
    all_prongs_cleared = (
        isinstance(scrutiny, dict)
        and scrutiny.get("prong1_2014TestPassed") is True
        and scrutiny.get("prong2_causalIndependence") is True
        and scrutiny.get("prong3_irreversiblePermanence") is True
        and scrutiny.get("prong4_multiOutletVerified") is True
    )

    cap_limit = float(canonical_rules.get("standardDailyCap", 0.5))
    pos_cap_limit = float(canonical_rules.get("tceWindowDailyPositiveCap", 0.63)) if tce_active else cap_limit
    requested_event_type = EVENT_TYPE_ALIASES.get(str(entry.get("eventType", "")).upper().strip())

    event_ok = False
    event_reason = None
    if requested_event_type:
        event_ok, event_reason = _check_event_claim(entry, requested_event_type, canonical_rules, grounding_info)
        if not all_prongs_cleared:
            event_ok, event_reason = False, "not all four strictScrutiny prongs were true"
        if not event_ok:
            print(f"Info: {requested_event_type} claim downgraded to STANDARD_DAY: {event_reason}")
            entry["eventDowngradeReason"] = event_reason

    if event_ok:
        lo, hi = sorted(canonical_rules["eventDeltaRanges"][requested_event_type])
        entry["eventType"] = requested_event_type
        daily_delta = round(max(lo, min(hi, float(entry["eventDelta"]))), 2)
        entry["eventDelta"] = daily_delta
        capped = False
    else:
        entry["eventType"] = "STANDARD_DAY"
        entry["eventSector"] = None
        entry["eventDelta"] = None
        entry["eventSourceUrls"] = []
        if raw_delta > pos_cap_limit:
            daily_delta = pos_cap_limit
            capped = True
        elif raw_delta < -cap_limit:
            daily_delta = -cap_limit
            capped = True
        else:
            daily_delta = raw_delta
            capped = False

    if tce_active and entry["eventType"] == "STANDARD_DAY":
        entry["tceWindowActive"] = True
        entry["tceWindowDay"] = active_tce_window["tceDay"]
        entry["tceWindowRemainingDays"] = active_tce_window["remainingDays"]
        entry["tceWindowSectors"] = active_tce_window["matchingSectors"]
    else:
        entry["tceWindowActive"] = False

    # Enforce Weekly Hindsight Reversion Delta if present
    weekly_hindsight = entry.get("weeklyHindsight")
    reversion_delta = 0.0
    if weekly_hindsight and isinstance(weekly_hindsight, dict):
        max_rev = float(canonical_rules.get("weeklyHindsightMaxReversionDelta", 0.30))
        # Audited items must refer to days inside the audit window; anything else is discarded.
        target_day = entry["day"]
        lookback = int(canonical_rules.get("weeklyHindsightLookbackDays", 7))
        items = weekly_hindsight.get("auditedItems") or []
        kept = [
            it for it in items
            if isinstance(it, dict)
            and str(it.get("originalDay", "")).lstrip("-").isdigit()
            and target_day - lookback < int(it["originalDay"]) < target_day
        ]
        if len(kept) != len(items):
            print(f"Info: discarded {len(items) - len(kept)} weekly audit items outside the audit window.")
        weekly_hindsight["auditedItems"] = kept
        raw_rev = float(weekly_hindsight.get("reversionDelta", 0.0))
        reversion_delta = max(-max_rev, min(max_rev, round(raw_rev, 2)))
        weekly_hindsight["reversionDelta"] = reversion_delta
        if reversion_delta != 0.0:
            weekly_hindsight["status"] = "REVERSION_APPLIED"
        else:
            weekly_hindsight["status"] = "AFFIRMED_PERMANENT"

    total_delta = round(daily_delta + reversion_delta, 2)
    entry["dailyDelta"] = daily_delta
    entry["reversionDelta"] = reversion_delta
    entry["delta"] = total_delta
    entry["rawDelta"] = raw_delta
    entry["capped"] = capped
    entry["capLimit"] = cap_limit
    entry["verifiedItemCount"] = verified_count
    entry["sourceItemCount"] = len(sector_feed)

    floor, ceiling = canonical_rules.get("parityBounds", [0.0, 100.0])
    new_current = round(prev_current + total_delta, 2)
    new_current = max(float(floor), min(float(ceiling), new_current))
    entry["current"] = new_current

    return entry


def _check_event_claim(entry: dict, event_type: str, canonical_rules: dict, grounding_info: dict | None) -> tuple[bool, str | None]:
    """Checks the fixed preconditions for a TCE/TFE claim. The model judges whether the event qualifies;
    Python only checks that the claim is well-formed, from a structural sector, correctly signed, and
    backed by enough independent, search-grounded sources."""
    ranges = canonical_rules.get("eventDeltaRanges", {})
    if event_type not in ranges:
        return False, f"{event_type} has no locked delta range"

    sector = entry.get("eventSector")
    if sector not in canonical_rules.get("requiredSectors", []):
        return False, f"eventSector {sector!r} is not a known sector"
    if sector == "MEME" and not canonical_rules.get("memeCanTriggerTceOrTfe", False):
        return False, "MEME cannot trigger a TCE or TFE"

    try:
        magnitude = float(entry.get("eventDelta"))
    except (TypeError, ValueError):
        return False, "eventDelta missing or not a number"
    if (event_type == "TCE" and magnitude <= 0) or (event_type == "TFE" and magnitude >= 0):
        return False, f"eventDelta {magnitude} has the wrong sign for a {event_type}"

    min_sources = int(canonical_rules.get("eventMinIndependentSources", 2))
    verified_domains = set()
    verified_urls = []
    for url in entry.get("eventSourceUrls") or []:
        probe = {"sector": sector, "sourceUrl": url}
        if _is_source_verified(probe, canonical_rules, grounding_info):
            host = urllib.parse.urlparse(probe["sourceUrl"]).netloc.lower()
            verified_domains.add(host[4:] if host.startswith("www.") else host)
            verified_urls.append(probe["sourceUrl"])
    entry["eventSourceUrls"] = verified_urls
    if len(verified_domains) < min_sources:
        return False, f"only {len(verified_domains)} independent grounded outlet(s) confirm it; {min_sources} required"

    return True, None


def build_history_context(logs: list[dict], target_day: int, lookback: int) -> tuple[list[dict], set[str]]:
    """Returns the trailing window's scored items (compact, for the prompt) and their normalized source URLs."""
    history = []
    urls = set()
    for log in logs:
        day = int(log.get("day", -999))
        if not (target_day - lookback <= day < target_day) or day < 0:
            continue
        items = []
        for it in log.get("sectorFeed", []):
            # Items zeroed as unverified or duplicate never counted, so they do not block a later citation.
            if it.get("sourceUrl") and "ZEROED]" not in (it.get("headline") or ""):
                urls.add(normalize_url(it["sourceUrl"]))
            items.append({
                "sector": it.get("sector"),
                "delta": it.get("delta"),
                "headline": it.get("headline"),
                "sourceUrl": it.get("sourceUrl"),
            })
        history.append({
            "day": day,
            "date": log.get("date"),
            "eventType": log.get("eventType"),
            "delta": log.get("delta"),
            "current": log.get("current"),
            "items": items,
        })
    return history, urls


def run_dry_run_check(canonical_rules: dict):
    """Runs deterministic validation checks on synthetic sample data without calling Gemini or writing files."""
    prev_log = {"day": 6, "date": "2026-11-23", "current": 75.9}
    sample_entry = {
        "day": 7,
        "date": "2026-11-24",
        "label": "DAY 7: DRY RUN VALIDATION",
        "eventType": "TEMPORAL_CONVERGENCE_EVENT",  # Should be forced to STANDARD_DAY because prongs are False
        "strictScrutiny": {
            "prong1_2014TestPassed": False,
            "prong2_causalIndependence": False,
            "prong3_irreversiblePermanence": False,
            "prong4_multiOutletVerified": False,
        },
        "previous": 75.9,
        "current": 99.0,  # Intentionally wrong; Python must recompute
        "delta": 4.0,     # Intentionally wrong; Python must recompute
        "rawDelta": 9.9,  # Intentionally wrong; Python must recompute
        "capped": False,
        "capLimit": 0.5,
        "echoes": [],
        "realignment": [],
        "anomalies": [],
        "sectorFeed": [
            {"sector": "POL", "delta": 0.15, "headline": "Policy A", "source": "Reuters", "sourceUrl": "https://www.reuters.com/world/a"},
            {"sector": "POL", "delta": 0.05, "headline": "Unverified Blog", "source": "Blog", "sourceUrl": "https://random-blog.example.com/post"},
            {"sector": "ECON", "delta": 0.10, "headline": "Markets B", "source": "Bloomberg", "sourceUrl": "https://www.bloomberg.com/news/b"},
            {"sector": "ECON", "delta": -0.05, "headline": "Markets C", "source": "AP", "sourceUrl": "https://apnews.com/article/c"},
            {"sector": "TECH", "delta": 0.10, "headline": "Tech D", "source": "BBC", "sourceUrl": "https://www.bbc.com/news/d"},
            {"sector": "TECH", "delta": 0.05, "headline": "Tech E", "source": "NPR", "sourceUrl": "https://www.npr.org/e"},
            {"sector": "SOC", "delta": 0.05, "headline": "Soc F", "source": "PBS", "sourceUrl": "https://www.pbs.org/f"},
            {"sector": "SOC", "delta": -0.05, "headline": "Soc G", "source": "AFP", "sourceUrl": "https://www.afp.com/g"},
            {"sector": "GLOB", "delta": 0.10, "headline": "Glob H", "source": "Reuters", "sourceUrl": "https://reuters.com/h"},
            {"sector": "GLOB", "delta": 0.05, "headline": "Glob I", "source": "BBC", "sourceUrl": "https://www.bbc.co.uk/i"},
            {"sector": "SCI", "delta": 0.10, "headline": "Sci J", "source": "NASA", "sourceUrl": "https://www.nasa.gov/j"},
            {"sector": "SCI", "delta": 0.05, "headline": "Sci K", "source": "Nature", "sourceUrl": "https://www.nature.com/k"},
            {"sector": "LAW", "delta": 0.10, "headline": "Law L", "source": "SCOTUS", "sourceUrl": "https://www.supremecourt.gov/l"},
            {"sector": "LAW", "delta": 0.05, "headline": "Law M", "source": "ICJ", "sourceUrl": "https://www.icj-cij.org/m"},
            {"sector": "MEME", "delta": 0.15, "headline": "Vibe N", "source": "Variety", "sourceUrl": "https://variety.com/n"},
            {"sector": "MEME", "delta": 0.15, "headline": "Vibe O", "source": "Billboard", "sourceUrl": "https://www.billboard.com/o"},
        ],
        "skepticAudit": "Dry run test.",
        "forecast": "Dry run forecast.",
        "weeklyHindsight": None,
    }

    pristine_sample = json.loads(json.dumps(sample_entry))

    def grounding_for(urls):
        urls = set(urls)
        resolved = {normalize_url(u) for u in urls}
        domains = {r.split("/")[0] for r in resolved if r}
        return {"uris": urls, "titles": set(), "uri_to_title": {}, "redirects": {},
                "resolvedUrls": resolved, "resolvedDomains": domains}

    sample_grounding = grounding_for(it["sourceUrl"] for it in sample_entry["sectorFeed"])

    def fresh(**overrides):
        e = json.loads(json.dumps(pristine_sample))
        e.update(overrides)
        return e

    validated = validate_and_clamp_log_entry(sample_entry, prev_log, canonical_rules, grounding_info=sample_grounding)
    feed_sum = round(sum(float(x["delta"]) for x in validated["sectorFeed"]), 2)
    assert validated["rawDelta"] == feed_sum, f"rawDelta {validated['rawDelta']} != {feed_sum}"
    assert validated["eventType"] == "STANDARD_DAY", "eventType bypass was not blocked"
    assert validated["capped"] is True, "expected daily cap to engage"
    assert validated["delta"] == 0.5, f"expected clamped delta 0.5, got {validated['delta']}"
    assert validated["current"] == 76.4, f"expected current 76.4, got {validated['current']}"
    assert validated["sectorFeed"][1]["delta"] == 0.0, "unverified source was not zeroed"
    assert "[UNVERIFIED SOURCE ZEROED]" in validated["sectorFeed"][1]["headline"]
    meme_sum = round(sum(float(x["delta"]) for x in validated["sectorFeed"] if x["sector"] == "MEME"), 2)
    assert abs(meme_sum) <= 0.20, f"MEME net sum {meme_sum} exceeded 0.20 cap"

    # Verify 7-Day TCE Convergence Window multiplier (1.25x on matching structural sector, +0.63% cap, MEME excluded)
    tce_history = [
        {
            "day": 6,
            "date": "2026-11-23",
            "eventType": "TCE",
            "sectorFeed": [{"sector": "LAW", "delta": 2.5}],
        }
    ]
    active_win = get_active_tce_window(tce_history, 7, canonical_rules)
    assert active_win and active_win["active"] is True and active_win["matchingSectors"] == ["LAW"]
    tce_sample = json.loads(json.dumps(sample_entry))
    # Reset sample deltas so LAW gets 0.20 -> 0.25 (1.25x) and positive cap is +0.63
    tce_sample["sectorFeed"][12]["delta"] = 0.20  # LAW
    tce_validated = validate_and_clamp_log_entry(
        tce_sample, prev_log, canonical_rules, grounding_info=sample_grounding, active_tce_window=active_win
    )
    assert tce_validated["tceWindowActive"] is True
    assert tce_validated["sectorFeed"][12]["delta"] == 0.25, f"Expected 1.25x LAW boost 0.25, got {tce_validated['sectorFeed'][12]['delta']}"
    assert tce_validated["delta"] == 0.63, f"Expected TCE window positive cap 0.63, got {tce_validated['delta']}"
    # Verify TFE never opens a window
    tfe_history = [{"day": 6, "date": "2026-11-23", "eventType": "TFE", "sectorFeed": [{"sector": "LAW", "delta": -4.0}]}]
    assert get_active_tce_window(tfe_history, 7, canonical_rules) is None

    # Verify grounding redirect URL fallback using uri_to_title
    redirect_good = {"sector": "POL", "delta": 0.1, "sourceUrl": "https://vertexaisearch.cloud.google.com/grounding-api-redirect/good"}
    redirect_bad = {"sector": "POL", "delta": 0.1, "sourceUrl": "https://vertexaisearch.cloud.google.com/grounding-api-redirect/bad"}
    mock_grounding = {
        "uris": {redirect_good["sourceUrl"], redirect_bad["sourceUrl"]},
        "redirects": {},
        "titles": {"afp.com", "random-blog.example.com"},
        "uri_to_title": {
            redirect_good["sourceUrl"]: "afp.com",
            redirect_bad["sourceUrl"]: "random-blog.example.com",
        },
    }
    assert _is_source_verified(redirect_good, canonical_rules, mock_grounding) is True
    assert _is_source_verified(redirect_bad, canonical_rules, mock_grounding) is False

    # A redirect URI the model invented (not among the returned search results) is rejected.
    invented_redirect = {"sector": "POL", "delta": 0.1,
                         "sourceUrl": "https://vertexaisearch.cloud.google.com/grounding-api-redirect/invented"}
    assert _is_source_verified(invented_redirect, canonical_rules, mock_grounding) is False

    # Allowlisted domain that was NEVER returned in this session's search results is zeroed.
    fab = fresh()
    fab["sectorFeed"][0]["sourceUrl"] = "https://www.reuters.com/world/made-up-article-123456789/"
    no_reuters_grounding = grounding_for(
        it["sourceUrl"] for it in sample_entry["sectorFeed"] if "reuters.com" not in it["sourceUrl"]
    )
    fab_v = validate_and_clamp_log_entry(fab, prev_log, canonical_rules, grounding_info=no_reuters_grounding)
    assert fab_v["sectorFeed"][0]["delta"] == 0.0 and "[UNVERIFIED SOURCE ZEROED]" in fab_v["sectorFeed"][0]["headline"]
    assert fab_v["verifiedItemCount"] == 13, f"expected 13 verified, got {fab_v['verifiedItemCount']}"
    # Without any grounding metadata nothing verifies.
    none_v = validate_and_clamp_log_entry(fresh(), prev_log, canonical_rules, grounding_info=None)
    assert none_v["verifiedItemCount"] == 0 and none_v["delta"] == 0.0

    # Prong 2: a source scored in the trailing window, or cited twice today, is zeroed.
    hist_urls = {normalize_url("https://www.bloomberg.com/news/b")}
    dup = fresh()
    dup["sectorFeed"][5]["sourceUrl"] = "https://www.bbc.com/news/d/"  # same page as TECH item 4, trailing slash
    dup_v = validate_and_clamp_log_entry(dup, prev_log, canonical_rules, grounding_info=sample_grounding, history_urls=hist_urls)
    assert dup_v["sectorFeed"][2]["delta"] == 0.0 and "[ALREADY SCORED ZEROED]" in dup_v["sectorFeed"][2]["headline"]
    assert dup_v["sectorFeed"][5]["delta"] == 0.0 and "[ALREADY SCORED ZEROED]" in dup_v["sectorFeed"][5]["headline"]
    hist, urls = build_history_context(
        [{"day": 5, "date": "2026-11-22", "sectorFeed": [
            {"sector": "POL", "delta": 0.1, "headline": "ok", "sourceUrl": "https://apnews.com/x"},
            {"sector": "POL", "delta": 0.0, "headline": "bad [UNVERIFIED SOURCE ZEROED]", "sourceUrl": "https://apnews.com/y"}]},
         {"day": -1, "date": "2026-11-16", "sectorFeed": []}],
        target_day=7, lookback=7)
    assert [h["day"] for h in hist] == [5] and urls == {"apnews.com/x"}

    # Event claims: model judges magnitude; Python enforces locked range, sign, sector and independent sources.
    prongs = {k: True for k in pristine_sample["strictScrutiny"]}
    ev_urls = ["https://www.reuters.com/world/a", "https://apnews.com/article/c"]
    tce_lo, tce_hi = sorted(canonical_rules["eventDeltaRanges"]["TCE"])
    tfe_lo, tfe_hi = sorted(canonical_rules["eventDeltaRanges"]["TFE"])

    def claim(**kw):
        e = fresh(strictScrutiny=prongs, eventSourceUrls=list(ev_urls), **kw)
        return validate_and_clamp_log_entry(e, prev_log, canonical_rules, grounding_info=sample_grounding)

    big_tce = claim(eventType="TEMPORAL_CONVERGENCE_EVENT", eventSector="LAW", eventDelta=7.0)
    assert big_tce["eventType"] == "TCE" and big_tce["delta"] == tce_hi, big_tce["delta"]
    small_tce = claim(eventType="TCE", eventSector="LAW", eventDelta=0.8)
    assert small_tce["eventType"] == "TCE" and small_tce["delta"] == tce_lo, small_tce["delta"]
    big_tfe = claim(eventType="TFE", eventSector="GLOB", eventDelta=-20.0)
    assert big_tfe["eventType"] == "TFE" and big_tfe["delta"] == tfe_lo, big_tfe["delta"]
    assert claim(eventType="TCE", eventSector="MEME", eventDelta=3.0)["eventType"] == "STANDARD_DAY"
    assert claim(eventType="TCE", eventSector="LAW", eventDelta=-3.0)["eventType"] == "STANDARD_DAY"
    one_src = fresh(strictScrutiny=prongs, eventType="TCE", eventSector="LAW", eventDelta=3.0,
                    eventSourceUrls=["https://www.reuters.com/world/a", "https://reuters.com/h"])
    assert validate_and_clamp_log_entry(one_src, prev_log, canonical_rules, grounding_info=sample_grounding)["eventType"] == "STANDARD_DAY"
    no_prongs = fresh(eventType="TFE", eventSector="GLOB", eventDelta=-5.0, eventSourceUrls=list(ev_urls))
    assert validate_and_clamp_log_entry(no_prongs, prev_log, canonical_rules, grounding_info=sample_grounding)["eventType"] == "STANDARD_DAY"

    # Weekly audit items must refer to days inside the audit window.
    wk = fresh(weeklyHindsight={"reversionDelta": -0.9, "auditedItems": [
        {"originalDay": 3, "verdict": "DISSOLVED"}, {"originalDay": 0, "verdict": "DISSOLVED"},
        {"originalDay": 7, "verdict": "DISSOLVED"}, {"originalDay": "x", "verdict": "DISSOLVED"}]})
    wk_v = validate_and_clamp_log_entry(wk, prev_log, canonical_rules, grounding_info=sample_grounding)
    assert [i["originalDay"] for i in wk_v["weeklyHindsight"]["auditedItems"]] == [3]
    assert wk_v["reversionDelta"] == -canonical_rules["weeklyHindsightMaxReversionDelta"]

    # groundingSupports attribution: the model's URL is unusable, but Google links the headline to a real result.
    redir = "https://vertexaisearch.cloud.google.com/grounding-api-redirect/" + "A" * 90
    redir2 = "https://vertexaisearch.cloud.google.com/grounding-api-redirect/" + "B" * 90
    sup_grounding = {
        "uris": {redir, redir2}, "titles": {"apnews.com", "reuters.com"},
        "uri_to_title": {redir: "apnews.com", redir2: "reuters.com"},
        "redirects": {redir: "https://apnews.com/article/real-story-0f9e8d", redir2: None},
        "resolvedUrls": {"apnews.com/article/real-story-0f9e8d"}, "resolvedDomains": set(),
        "supports": [
            {"text": '"headline": "Senate passes permitting reform bill for data centers",', "uris": [redir]},
            {"text": "Court blocks tariff order", "uris": [redir2]},
        ],
    }
    att = {"sector": "ECON", "delta": 0.1, "headline": "Senate passes permitting reform bill for data centers",
           "sourceUrl": "https://apnews.com/article/legislation-senate-permitting-a1b2c3d4e5f6"}
    assert _is_source_verified(att, canonical_rules, sup_grounding) is True
    assert att["sourceUrl"] == "https://apnews.com/article/real-story-0f9e8d" and att["sourceAttribution"] == "groundingSupports"
    # Attribution falls back to the grounding title when the redirect could not be resolved.
    att2 = {"sector": "LAW", "delta": 0.1, "headline": "Federal court blocks tariff order", "sourceUrl": "N/A"}
    assert _is_source_verified(att2, canonical_rules, sup_grounding) is True and att2["sourceUrl"] == redir2
    # A source already used today is skipped, and an unattributed headline stays unverified.
    att3 = {"sector": "ECON", "delta": 0.1, "headline": "Senate passes permitting reform bill for data centers", "sourceUrl": "N/A"}
    assert _is_source_verified(att3, canonical_rules, sup_grounding, taken={"apnews.com/article/real-story-0f9e8d"}) is False
    att4 = {"sector": "POL", "delta": 0.1, "headline": "Something nobody searched for at all", "sourceUrl": "N/A"}
    assert _is_source_verified(att4, canonical_rules, sup_grounding) is False
    # Truncated-but-unambiguous redirect URL still matches its search result.
    trunc = {"sector": "POL", "delta": 0.1, "headline": "x", "sourceUrl": redir[:-5]}
    assert _is_source_verified(trunc, canonical_rules, sup_grounding) is True

    # Billing/quota errors stop immediately (no retries); the per-run call budget is enforced.
    global _gemini_calls_made
    real_urlopen = urllib.request.urlopen
    calls = {"n": 0}

    def gen(temp):
        text, _ = gemini_generate("k", "m", "p", temperature=temp)
        return text

    def fake_402(*a, **k):
        calls["n"] += 1
        raise urllib.error.HTTPError("u", 402, "Payment Required", {}, __import__("io").BytesIO(b'{"error":"depleted"}'))

    def fake_timeout(*a, **k):
        calls["n"] += 1
        raise TimeoutError("timed out")

    class FakeResp:
        def __init__(self, body):
            self.body = body
        def read(self):
            return self.body
        def __enter__(self):
            return self
        def __exit__(self, *a):
            return False

    sent = {}

    def fake_ok(req, timeout=None):
        calls["n"] += 1
        sent["url"], sent["headers"] = req.full_url, dict(req.header_items())
        return FakeResp(json.dumps({"candidates": [{"content": {"parts": [{"text": "hello"}]}}]}).encode())

    try:
        urllib.request.urlopen = fake_402
        _gemini_calls_made = 0
        try:
            call_gemini_with_retries("T", [0.0, 0.1, 0.2], gen)
            raise AssertionError("402 should raise")
        except GeminiFatalError as e:
            assert "credits are depleted" in str(e)
        assert calls["n"] == 1, f"402 was retried {calls['n']} times"

        urllib.request.urlopen = fake_timeout
        calls["n"] = 0
        _gemini_calls_made = MAX_GEMINI_CALLS_PER_RUN - 2
        try:
            call_gemini_with_retries("T", [0.0, 0.1, 0.2], gen)
            raise AssertionError("budget should raise")
        except GeminiBudgetExhausted:
            pass
        assert calls["n"] == 2, f"budget allowed {calls['n']} calls, expected 2"

        urllib.request.urlopen = fake_ok
        _gemini_calls_made = 0
        assert call_gemini_with_retries("T", [0.0], gen) == "hello"
        assert "key=" not in sent["url"] and sent["headers"].get("X-goog-api-key") == "k", "API key must go in a header"
    finally:
        urllib.request.urlopen = real_urlopen
        _gemini_calls_made = 0

    # Two-stage pipeline: gather lines are attributed to search results via groundingSupports only.
    r1 = "https://vertexaisearch.cloud.google.com/grounding-api-redirect/" + "R" * 90
    r2 = "https://vertexaisearch.cloud.google.com/grounding-api-redirect/" + "S" * 90
    r3 = "https://vertexaisearch.cloud.google.com/grounding-api-redirect/" + "T" * 90
    g_info = {
        "uris": {r1, r2, r3}, "titles": {"apnews.com", "example-blog.com", "bbc.com"},
        "uri_to_title": {r1: "apnews.com", r2: "example-blog.com", r3: "bbc.com"},
        "redirects": {r1: "https://apnews.com/article/senate-budget-deal-9f8e7d", r2: "https://example-blog.com/post", r3: None},
        "resolvedUrls": {"apnews.com/article/senate-budget-deal-9f8e7d", "example-blog.com/post"},
        "resolvedDomains": set(),
        "supports": [
            {"text": "Senate reaches bipartisan budget deal to avert shutdown | apnews.com", "uris": [r1]},
            {"text": "Lawmakers trade barbs over spending plan | example-blog.com", "uris": [r2]},
            {"text": "Parliament approves new election law after long debate | bbc.com", "uris": [r3]},
        ],
    }
    g_text = "\n".join([
        "Senate reaches bipartisan budget deal to avert shutdown | apnews.com",
        "Lawmakers trade barbs over spending plan | example-blog.com",
        "Governor resigns amid scandal | reuters.com",
        "Parliament approves new election law after long debate | bbc.com",
    ])
    cands, leftover = candidates_from_gather(g_text, g_info, "POL", canonical_rules, exclude=set())
    assert [c["url"] for c in cands] == ["https://apnews.com/article/senate-budget-deal-9f8e7d", r3], cands
    assert cands[0]["outlet"] == "apnews.com" and cands[1]["outlet"] == "bbc.com"
    # Lines without a usable search record are handed to independent verification, not accepted.
    assert [h for h, _ in leftover] == ["Lawmakers trade barbs over spending plan", "Governor resigns amid scandal"]
    # Sources already scored in the trailing window are excluded.
    assert candidates_from_gather(g_text, g_info, "POL", canonical_rules,
                                  exclude={"apnews.com/article/senate-budget-deal-9f8e7d"})[0][0]["url"] == r3

    # Independent verification via Google News RSS (matching step; no network in the dry run).
    news_items = [
        {"title": "Governor resigns amid scandal - Some Blog", "link": "https://news.google.com/rss/articles/BLOG",
         "pubDate": "Mon, 30 Nov 2026 21:25:00 GMT", "sourceUrl": "https://someblog.example"},
        {"title": "Governor resigns amid scandal - Reuters", "link": "https://news.google.com/rss/articles/OLD",
         "pubDate": "Mon, 02 Nov 2026 10:00:00 GMT", "sourceUrl": "https://www.reuters.com"},
        {"title": "Governor quits - AP News", "link": "https://news.google.com/rss/articles/DIFF",
         "pubDate": "Mon, 30 Nov 2026 21:25:00 GMT", "sourceUrl": "https://apnews.com"},
        {"title": "Governor resigns amid scandal - AP News", "link": "https://news.google.com/rss/articles/GOOD",
         "pubDate": "Tue, 01 Dec 2026 09:00:00 GMT", "sourceUrl": "https://apnews.com"},
    ]
    m = match_news_item("Governor resigns amid scandal", news_items, "POL", canonical_rules, "2026-11-30", "2026-12-01")
    assert m and m["url"].endswith("/GOOD") and m["outlet"] == "apnews.com" and m["verifiedVia"] == "googleNewsRss", m
    assert match_news_item("Governor resigns amid scandal", news_items[:3], "POL", canonical_rules,
                           "2026-11-30", "2026-12-01") is None, "non-allowlisted, stale or mismatched titles must not verify"
    rss_item = {"sector": "POL", "delta": 0.1, "headline": "Governor resigns amid scandal", "sourceUrl": m["url"]}
    assert _is_source_verified(rss_item, canonical_rules,
                               {"verifiedSources": {normalize_url(m["url"]): "apnews.com"}}) is True
    meme_wire_ok = bool(canonical_rules.get("memeAlsoAllowsStandardDomains", False))
    assert _is_source_verified(dict(rss_item, sector="MEME"), canonical_rules,
                               {"verifiedSources": {normalize_url(m["url"]): "apnews.com"}}) is meme_wire_ok
    assert "apnews.com" in _allowlist_for("MEME", canonical_rules) and "variety.com" in _allowlist_for("MEME", canonical_rules)
    assert "variety.com" not in _allowlist_for("POL", canonical_rules), "meme trade press must stay out of structural sectors"
    assert _is_source_verified(dict(rss_item, sector="MEME"), canonical_rules,
                               {"verifiedSources": {normalize_url(m["url"]): "tmz.com"}}) is False

    for n, c in enumerate(cands, 1):
        c["candidateId"] = f"POL-{n}"
    judged = {"sectorFeed": [
        {"candidateId": "POL-1", "sector": "ECON", "delta": 0.2, "headline": "Senate reaches bipartisan budget deal"},
        {"candidateId": "POL-9", "sector": "POL", "delta": 0.2, "headline": "Invented story",
         "sourceUrl": "https://apnews.com/article/made-up"},
    ], "eventSourceIds": ["POL-1", "POL-7"]}
    apply_candidate_ids(judged, cands, canonical_rules)
    assert judged["sectorFeed"][0]["sector"] == "POL" and judged["sectorFeed"][0]["sourceUrl"].startswith("https://apnews.com/article/senate")
    assert judged["sectorFeed"][1]["sourceUrl"] == "", "unknown candidateId must lose any model-written URL"
    assert {i["sector"] for i in judged["sectorFeed"]} >= set(canonical_rules["requiredSectors"])
    assert judged["eventSourceUrls"] == [cands[0]["url"]]
    pipe = fresh(sectorFeed=judged["sectorFeed"], eventSourceIds=[], strictScrutiny=pristine_sample["strictScrutiny"])
    pipe_v = validate_and_clamp_log_entry(pipe, prev_log, canonical_rules, grounding_info=g_info)
    assert pipe_v["verifiedItemCount"] == 1 and pipe_v["sectorFeed"][0]["delta"] == 0.2
    assert pipe_v["sectorFeed"][1]["delta"] == 0.0 and pipe_v["delta"] == 0.2

    # Every sector has a gather prompt, and it is part of the locked prompt hash.
    for sector in canonical_rules["requiredSectors"]:
        gp = build_gather_prompt(canonical_rules, sector, "2026-12-01", "2026-12-02", "2026-12-03")
        assert "Google Search" in gp and "Do not write URLs" in gp
    tweaked = json.loads(json.dumps(canonical_rules))
    tweaked["gatherArticlesPerSector"] = int(canonical_rules.get("gatherArticlesPerSector", 4)) + 1
    assert compute_prompt_template_sha256(tweaked) != compute_prompt_template_sha256(canonical_rules)

    # The locked judge must be the model that actually answers.
    assert served_model_matches("gemini-3.5-flash-lite", "gemini-3.5-flash-lite")
    assert served_model_matches("gemini-3.5-flash-lite", "gemini-3.5-flash-lite-001")
    assert not served_model_matches("gemini-2.5-flash", "gemini-3.5-flash-lite")
    assert not served_model_matches("gemini-3.5-flash", "gemini-3.5-flash-lite")
    try:
        urllib.request.urlopen = lambda req, timeout=None: FakeResp(json.dumps({
            "modelVersion": "gemini-3.5-flash-lite",
            "candidates": [{"content": {"parts": [{"text": "hi"}]}}]}).encode())
        _gemini_calls_made = 0
        try:
            gemini_generate("k", "gemini-2.5-flash", "p")
            raise AssertionError("a rerouted model must be rejected")
        except GeminiFatalError as e:
            assert "rerouted" in str(e)
        assert gemini_generate("k", "gemini-3.5-flash-lite", "p")[1]["modelVersion"] == "gemini-3.5-flash-lite"
    finally:
        urllib.request.urlopen = real_urlopen
        _gemini_calls_made = 0

    print("DRY RUN PASSED: caps, grounded sources, two-stage gather/judge candidate mapping, groundingSupports attribution, spend guards, no-double-counting, locked event ranges, audit window, MEME bounds, TCE window, and math invariants verified.")


def main():
    if "--verify-only" in sys.argv:
        verify_engine_lock(ENGINE_LOCK_PATH)
        return

    canonical_rules = verify_engine_lock(ENGINE_LOCK_PATH)

    if "--dry-run" in sys.argv:
        run_dry_run_check(canonical_rules)
        return

    api_key = os.environ.get("GEMINI_API_KEY") or os.environ.get("GEMINI")
    if not api_key:
        print("ERROR: Neither GEMINI_API_KEY nor GEMINI environment variable is set.", file=sys.stderr)
        sys.exit(1)

    REQUIRE_SERVED_MODEL_MATCH[0] = bool(canonical_rules.get("requireServedModelMatch", True))
    judge_model = canonical_rules.get("judgeModel")
    if not judge_model:
        print("ERROR: engine_lock.json canonicalRules has no judgeModel.", file=sys.stderr)
        sys.exit(1)
    env_model = os.environ.get("GEMINI_MODEL")
    if env_model and env_model != judge_model:
        print(f"Warning: ignoring GEMINI_MODEL={env_model}; the judge model is locked to {judge_model}.", file=sys.stderr)

    print(f"Loading telemetry state from: {TELEMETRY_PATH}")
    telemetry = load_telemetry(TELEMETRY_PATH)
    logs = telemetry.get("logs", [])
    if not logs:
        print("ERROR: No logs found in telemetry.json", file=sys.stderr)
        sys.exit(1)

    latest_log = logs[-1]
    target_day = latest_log["day"] + 1
    is_weekly_audit = (target_day % 7 == 0) or ("--weekly-audit" in sys.argv)

    prev_date = datetime.date.fromisoformat(latest_log["date"])
    target_date_obj = prev_date + datetime.timedelta(days=1)
    target_date = target_date_obj.isoformat()

    # Enforce UTC Date Gate to prevent future-dated runs
    today_utc = datetime.datetime.now(datetime.timezone.utc).date()
    if target_date_obj > today_utc:
        print(f"Target date {target_date} is in the future (UTC today: {today_utc}). Caught up; nothing to do.")
        sys.exit(EXIT_CAUGHT_UP)

    active_tce_window = get_active_tce_window(logs, target_day, canonical_rules)
    if active_tce_window:
        print(
            f"Active TCE Convergence Window: Triggered Day {active_tce_window['tceDay']} "
            f"(Day {active_tce_window['dayOfWindow']}/{canonical_rules.get('tceWindowDays', 7)}, "
            f"Sectors: {active_tce_window['matchingSectors']})"
        )

    print(f"Previous entry: Day {latest_log['day']} ({latest_log['date']}) @ {latest_log['current']}%")
    print(f"Targeting: Day {target_day} ({target_date}) [Weekly Hindsight Audit: {'ACTIVE' if is_weekly_audit else 'OFF'}]")

    system_prompt = build_system_rules_prompt(canonical_rules, is_weekly_audit=is_weekly_audit, target_day=target_day)

    lookback = int(canonical_rules.get("historyLookbackDays", 7))
    history, history_urls = build_history_context(logs, target_day, lookback)

    try:
        # Stage 1: gather real articles. Sources come from Google's search records, never from model text.
        print(f"Stage 1: gathering candidate articles per sector ({latest_log['date']} to {target_date})...")
        candidates, grounding_info = gather_all_candidates(
            api_key, judge_model, canonical_rules, latest_log["date"], target_date, history_urls
        )
        per_sector = {s: sum(1 for c in candidates if c["sector"] == s) for s in canonical_rules.get("requiredSectors", [])}
        print(f"Gathered {len(candidates)} verified candidate articles: {per_sector}")
        if not candidates:
            print("ERROR: Search produced no verifiable articles in any sector. Nothing was written; "
                  f"the next run will retry Day {target_day}.", file=sys.stderr)
            sys.exit(1)

        # Stage 2: judge the candidates (no search tool, so JSON mode is available).
        audit_req = ""
        if is_weekly_audit:
            audit_req = f"""6. Perform the 7-day WEEKLY HINDSIGHT AUDIT (Cycle {target_day // 7}). Audit the structural items (excluding MEME) listed below for Days {target_day - 6} to {target_day - 1} against Prong 3 (Irreversible Structural Permanence) with explicit hindsight verdicts and reasoned adjustment deltas.
"""
        public_candidates = [
            {"candidateId": c["candidateId"], "sector": c["sector"], "headline": c["headline"], "outlet": c["outlet"]}
            for c in candidates
        ]
        user_prompt = f"""The previous day was Day {latest_log['day']} ({latest_log['date']}) with timeline parity at {latest_log['current']}%.
Target Day: {target_day}
Target Date: {target_date}

Generate the telemetry record for Day {target_day} strictly adhering to:
1. The 4-Prong Strict Scrutiny Gatekeeper (apply the 2014 test rigorously to the 7 structural sectors; MEME is exempt from Prong 1).
2. Score ONLY the CANDIDATE ARTICLES below, referencing each by candidateId; at least 2 per sector where available.
3. The MEME sector vibe rubric and bounds (+/- 0.15% max per item, +/- 0.20% max net sector delta; cannot trigger TCE/TFE).
4. The 1.5x Cascading Nonsense Policy Multiplier if applicable.
5. Prong 2 (Causal Independence): do not score follow-up coverage of any development already listed under PREVIOUSLY SCORED ITEMS.
{audit_req}7. Output MUST be a single raw JSON object matching the required schema.

--- CANDIDATE ARTICLES (found via Google Search; the only articles you may score) ---
{json.dumps(public_candidates, ensure_ascii=False, indent=1)}

--- PREVIOUSLY SCORED ITEMS (trailing {lookback} days) ---
{json.dumps(history, ensure_ascii=False, indent=1)}
"""
        print(f"Stage 2: judging {len(candidates)} candidates with locked judge {judge_model}...")
        judge_meta = {}

        def judge_attempt(temp):
            text, info = gemini_generate(
                api_key, judge_model, user_prompt,
                system_instruction=system_prompt, json_mode=True, temperature=temp,
            )
            judge_meta["modelVersion"] = info.get("modelVersion")
            return _parse_json_lenient(text)

        judge_attempts = int(canonical_rules.get("maxIngestionAttempts", 3))
        raw_entry = call_gemini_with_retries("JUDGE", [round(0.1 * i, 2) for i in range(judge_attempts)], judge_attempt)
    except GeminiFatalError as e:
        print(f"ERROR: {e}", file=sys.stderr)
        print(f"Nothing was written; the next run will retry Day {target_day}.", file=sys.stderr)
        sys.exit(1)
    except GeminiBudgetExhausted as e:
        print(f"ERROR: {e} Nothing was written; the next run will retry Day {target_day}.", file=sys.stderr)
        sys.exit(1)

    if not isinstance(raw_entry, dict):
        print("ERROR: The judge returned no usable JSON. Nothing was written; "
              f"the next run will retry Day {target_day}.", file=sys.stderr)
        sys.exit(1)

    apply_candidate_ids(raw_entry, candidates, canonical_rules)
    validated_entry = validate_and_clamp_log_entry(
        raw_entry, latest_log, canonical_rules,
        grounding_info=grounding_info, active_tce_window=active_tce_window, history_urls=history_urls,
    )
    validated_entry["judgeModel"] = judge_model
    validated_entry["judgeModelVersion"] = judge_meta.get("modelVersion")
    validated_entry["candidateCount"] = len(candidates)

    min_share = float(canonical_rules.get("minVerifiedItemShare", 0.5))
    share = validated_entry["verifiedItemCount"] / max(1, validated_entry["sourceItemCount"])
    print(f"Verified sources: {validated_entry['verifiedItemCount']}/{validated_entry['sourceItemCount']} "
          f"({share:.0%}, minimum {min_share:.0%}); Gemini calls this run: {_gemini_calls_made}.")
    if share < min_share:
        print(f"ERROR: Below the {min_share:.0%} grounded-source minimum. Nothing was written; "
              f"the next run will retry Day {target_day}.", file=sys.stderr)
        sys.exit(1)

    telemetry["logs"].append(validated_entry)

    print(f"Atomic update: Writing Day {validated_entry['day']} -> Parity {validated_entry['current']}% (Delta: {validated_entry['delta']:+0.2f}%)")
    atomic_save_telemetry(TELEMETRY_PATH, telemetry)
    print(f"Telemetry successfully updated and verified under Anti-Tampering Engine Lock {ENGINE_VERSION}.")


if __name__ == "__main__":
    main()
