# EY-chatAgentX — Engineering Handoff

A conversational incident-response assistant over Windows event logs. Analysts point it at
`.evtx` files and, in plain English, run threat detections and interrogate the results. This
doc is a context handoff: what it is, how it works, and the **nuances that are easy to break**.

---

## 1. What it is
The detection engine is **Hayabusa** (a Rust EVTX tool + a Sigma-style `rules/` git submodule),
white-labeled as **"EY-chatAgentX"** — the word "Hayabusa" must never appear in user-facing output.
A **Python/FastAPI backend** shells out to the Hayabusa binary; a **self-hosted LLM** (Gemma 3 12B)
(a) routes plain-English messages to scans and (b) answers follow-ups. A **Next.js/React** frontend
is the chat UI. The LLM adds **no detection capability** — it's the conversational/interpretation layer.

## 2. THE core principle
**The model UNDERSTANDS; the code COMPUTES.** Every number (counts, filters, breakdowns) is computed
in Python over the full CSV, never by the model. The model only (1) extracts a structured filter and
(2) writes prose for explanations. This makes counts exact and **injection-proof**. Do NOT let the
model count rows — that reintroduces hallucination and was the root of most bugs.

## 3. Repo layout
```
backend/main.py            FastAPI endpoints, /chat orchestration, scan execution, downloads
backend/hayabusa_runner.py builds Hayabusa CLI argv, runs it, resolves per-command output files
backend/llm_agent.py       router + structured-filter extraction + deterministic apply + answerer
backend/summarizer.py      CSV -> compact JSON summary (levels, MITRE tactics, event_ids, ...)
backend/db.py              SQLite memory (jobs / messages / scans)
backend/report_builder.py  consulting-style HTML report (built fresh from summary + CSV)
backend/config.py models.py storage.py   settings / pydantic models / file I/O
backend/.env               LLM_PROVIDER/OLLAMA_URL/OLLAMA_MODEL (GITIGNORED — holds tunnel URL)
frontend/src/components/ChatApp.tsx  the whole chat UI;  Sidebar.tsx  sessions + New chat
rules/                     Hayabusa detection rules (git submodule)
HANDOFF.md WINDOWS_SETUP.md this doc + Windows runbook
```

## 4. Run (current state on the Mac dev box)
- Backend: `backend/venv/bin/python -m uvicorn backend.main:app --host 127.0.0.1 --port 8000`
  (defaults: HAYABUSA_BINARY=~/hayabusa-engine/hayabusa exists; RULES_DIR=./rules; JOBS_DIR=./jobs; DB=./jobs/agent.db)
- Frontend: `cd frontend && npm run dev` → localhost:3000 (calls localhost:8000)
- Model: Gemma3:12b on a Kaggle GPU notebook via a Cloudflare quick-tunnel. `backend/.env` OLLAMA_URL
  points at it and **changes every session/cell restart** — update `.env` + restart backend. Verify:
  `curl -sk $OLLAMA_URL/v1/models`. (See WINDOWS_SETUP.md for the exact Kaggle cells.)

## 5. Data flow
```
Upload .evtx -> POST /api/jobs (or /from-directory) -> job row in SQLite
POST /api/jobs/{id}/chat {message}
   -> llm_agent.route()  => intent: scan | refine | ask | unclear
      scan/refine -> hayabusa_runner.run() (FULL csv-timeline) -> summarizer -> scans row
                     reply = readout + Download shown/full + View Report
      ask         -> full_timeline_scan (run one if none) -> extract_query() (model structured
                     filter) -> apply_query() (deterministic over ALL rows) -> exact answer
GET /download[?full=1]   GET /report   GET /messages   GET /api/jobs (sessions)
```

---

## 6. CRITICAL NUANCES (read before changing anything)

1. **Model never sees the full CSV.** Per question it gets: summary + exact COMPUTED FACTS + ~40
   sample rows. The APP holds the full CSV and re-queries it each turn. Deliberate (exact, scales
   to 10k+ rows, no hallucination). "Give the model all rows" is the wrong instinct.

2. **csv-timeline ALWAYS runs full (all severities).** The runner does NOT pass `-m` for csv-timeline;
   `min_level` is only a display view. So the stored timeline is always complete and
   `full_timeline_scan` always returns a complete set.

3. **Severity views are EXACT tier, not floor.** "show low events" shows the 44 low ONLY
   (`summarizer.summarize(exact_level=...)`). floor / at_most / below still exist in `apply_query`,
   chosen by the model via `level_mode`. Consequence: "most suspicious"(=high) shows exactly high;
   any criticals would still be in the FULL csv + known to the model, just not the "shown" view.

4. **`db.full_timeline_scan` vs `latest_timeline_scan`.** Questions reason over `full_timeline_scan`
   (most recent UNFILTERED csv-timeline) so a prior filtered scan never starves a query. The report
   uses `latest_timeline_scan`. Don't swap them.

5. **Each command writes its OWN output file** (timeline.csv, search.csv, eid-metrics.csv,
   logon-summary*.csv). They used to share timeline.csv, so eid-metrics clobbered the detection
   timeline — a major past bug. Keep files per-command.

6. **Cross-turn filter contamination (nastiest past bug).** The previous filter is fed to
   `extract_query` ONLY on genuine follow-ups (`_FOLLOWUP_RE`: those/them/what about/...). Otherwise
   each question is fresh. Making carryover unconditional again = "how many critical" after a host
   query wrongly inherits the host → 0.

7. **Injection defense = deterministic answers.** count/list/filter answers are composed in Python
   (`_answer_from_facts`); only `kind=="explain"` uses the model (hardened prompt). Keep counts off
   the model.

8. **Routing is deterministic-guard-first** (`llm_agent.route`): `is_unintelligible()` gate →
   gibberish/numbers → unclear; `_ASK_OVERRIDE_RE` (how many/count/filter out/exclude/without/event id)
   → ask; `_LOGON_RE` → logon-summary; else LLM router (+ keyword fallback if model down). Don't remove.

9. **Structured filter** = `{levels[], level_mode(exact|floor|at_most|below), event_ids[], hosts[],
   keywords[], exclude, kind(count|list|explain)}`. `apply_query` applies it exactly: host = Computer
   column (NOT a keyword — that collided with rule titles); keywords prefer RuleTitle then details;
   exclude partitions (removed + remaining == total).

10. **Two-CSV download.** filtered scan returns download_url (exact shown tier) + download_full_url
    (?full=1). Frontend shows "Download shown" + "Download full timeline". Unfiltered → single button.
    Full data never hidden.

11. **Branding rules (chat + report):** no "Hayabusa", no "threat intelligence", no "AI generated",
    NO em dash (—). Report is generated fresh by `report_builder`, not from Hayabusa's HTML.

12. **Python 3.9** — avoid `X | Y` in evaluated annotations (use `Optional[...]`). `.gitignore` has a
    `hayabusa*` rule that would un-committable-ify `backend/hayabusa_runner.py`; a `!` negation fixes it.
    `backend/.env` is (correctly) ignored — recreate it on a new machine.

## 7. Test data + ground truth
- Real evtx on the Mac Desktop: `~/Desktop/evtx/*.evtx` (rich EDR sample), `~/Desktop/ey/` (Mimikatz).
  In-repo `test_files/evtx/*.evtx` are 0-byte placeholders — don't use.
- `~/Desktop/evtx` ground truth (all severities): **210 detections, host MSEDGEWIN10.**
  Levels: critical 0, high 24, medium 39, low 44, info 103. EventIDs: 1→180, 3→13, 11→9, 7→2, 13→2,
  4699→2, 12→1, 4698→1. EID1 by level: high20/med27/low38/info95. EID3: high2/med9/low1/info1.
  Tactics: Defense Evasion 67, PrivEsc 41, Execution 33, C2 13, Persistence 11, LatMov 4, Disc 1,
  CredAccess 1. (CSV labels Defense Evasion as "Stealth"; summarizer maps it back. CSV levels are
  abbreviated crit/high/med/low/info — normalize.)

## 8. Bugs found by adversarial red-team + fixed (don't reintroduce)
injection changing numbers; "on host X" fabricating an event for any host; exclude/except wrong totals;
"how many …" filler-word false zeros; multi-turn filter contamination; "below/under/less than" severity
inverted; logon dumping raw ANSI "scan failed"; download giving full 210 when "low (44)" shown.

## 9. Known limitations / deferred (not bugs)
- Rule-based detection only covers what the rules cover; the LLM interprets, it does not detect novel TTPs.
- AD detections (Kerberoasting/DCSync/NTDS) exist but need the DC Security log + right auditing.
- Scans run synchronously (fine for demo; move to background jobs for large real scans).
- Model hosting is Kaggle+Cloudflare (ephemeral URL); on-box Ollama is the pre-deploy step.
- "Local model" is a management safety story (we host it), NOT strict data residency; no third-party
  LLM SaaS (Groq/OpenAI/Gemini were removed).

## 10. Git
Remote origin = https://github.com/kediPraneet/dfir-lm.git (terminal authed as kediPraneet; the
eytest2512-commits repo is a different account with no write access). `.env` is not committed.
Push: `git add -A && git commit -m "…" && git push origin main`.

## 11. Where to start
Read `backend/llm_agent.py` (route / extract_query / apply_query / _answer_from_facts / answer_question)
and `backend/main.py` (the `/chat` handler) — ~90% of behavior. Check the tunnel first
(`curl -sk $OLLAMA_URL/v1/models`); if down, get a fresh Cloudflare URL and update `backend/.env`.
