"""
The conversational layer.

Two responsibilities, both against a SELF-HOSTED model (an OpenAI-compatible
endpoint — Kaggle-hosted Gemma over a Cloudflare tunnel, or a local Ollama).
Policy: no third-party LLM SaaS. There is no cloud fallback.

  route(message, last_scan) -> RouteResult
      Classify a chat turn as 'scan' | 'refine' | 'ask' and, for scan/refine,
      resolve the Hayabusa command + filters. JSON/structured output; on any
      model failure it degrades to a DETERMINISTIC keyword router so scans still
      route correctly (never a silent full-scan) and the pipeline stays testable
      with no model connected.

  answer_question(message, summary, history) -> str
      Full analyst-assistant answer grounded in the scan `summary`, allowed to
      add general DFIR knowledge and next-step suggestions, guard-railed against
      inventing data-specific facts. Falls back to a deterministic summary
      readout if the model is unreachable.
"""
from __future__ import annotations

import json
import logging
import os
import re
from dataclasses import dataclass, field
from typing import Any, Optional

from dotenv import load_dotenv

load_dotenv(dotenv_path=os.path.join(os.path.dirname(__file__), ".env"))

from backend.models import HayabusaCommand, HayabusaParams

logger = logging.getLogger(__name__)

OLLAMA_URL = os.environ.get("OLLAMA_URL", "").rstrip("/")
OLLAMA_MODEL = os.environ.get("OLLAMA_MODEL", "gemma3:27b")

_VALID_LEVELS = {"informational", "low", "medium", "high", "critical"}


@dataclass
class RouteResult:
    intent: str  # 'scan' | 'refine' | 'ask'
    params: HayabusaParams = field(default_factory=HayabusaParams)
    clarification: Optional[str] = None  # set when we must ask before scanning
    via: str = "llm"  # 'llm' | 'fallback' — for transparency/logging


# ── model client ──────────────────────────────────────────────────────────────

def _get_client() -> tuple[Any, str]:
    """OpenAI client pointed at our self-hosted endpoint. Raises if unset."""
    if not OLLAMA_URL:
        raise ValueError("OLLAMA_URL is not set — no self-hosted model configured.")
    import httpx
    from openai import OpenAI

    # verify=False tolerates corporate SSL inspection / quick-tunnel certs;
    # browser-like UA slips past Cloudflare bot checks on trycloudflare URLs.
    http_client = httpx.Client(
        verify=False,
        timeout=60.0,
        headers={"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36"},
    )
    client = OpenAI(base_url=f"{OLLAMA_URL}/v1", api_key="ollama", http_client=http_client)
    return client, OLLAMA_MODEL


def _extract_json(raw: str) -> str:
    """Salvage a JSON object from a chatty model reply."""
    raw = re.sub(r"<think>.*?</think>", "", raw, flags=re.DOTALL).strip()
    if raw.startswith("```"):
        raw = raw.split("```")[1]
        if raw.startswith("json"):
            raw = raw[4:]
        raw = raw.strip()
    # Grab the outermost {...} if there's surrounding prose.
    m = re.search(r"\{.*\}", raw, flags=re.DOTALL)
    return m.group(0) if m else raw


# ── routing ───────────────────────────────────────────────────────────────────

_ROUTER_SYSTEM = """
You are the router for a Windows event-log analysis assistant. Classify the user's
message and, when a scan is needed, map it to a Hayabusa command.

Return ONLY a JSON object. No prose, no markdown fences.

intent (required) — one of:
- "scan": the user wants to run/re-run a detection. Use this for the FIRST request,
  or any request for new results.
- "refine": the user wants to adjust the PREVIOUS scan (narrow by level, host, date,
  or change command). Only valid if a previous scan exists.
- "ask": the user is asking a QUESTION about results that already exist (why is X
  suspicious, what is event 4688, which host is worst, summarize, explain). No scan.
- "unclear": the message is random gibberish / keyboard mashing with NO discernible
  security or log-analysis meaning (e.g. "asdkjfh", "uhefcgewgcuyerg", "qwertyuiop", "123123").
  Use this ONLY when you genuinely cannot map the message to any request.

Understanding the request (IMPORTANT):
- Be lenient with security terms, including MISSPELLED or partial ones — interpret and route
  them normally, do NOT mark them unclear:
    "mimikat"/"mimicatz" -> search keyword "mimikatz"; "psexc" -> "psexec";
    "powershel" -> powershell; "rasmware"/"ransom" -> ransomware (csv-timeline);
    also lsass, kerberoast, dcsync, ntds, cobalt strike, beacon, lateral movement,
    persistence, exfil, logon, credential.
  CORRECT obvious tool-name misspellings when you set the keyword (output the canonical spelling).
- A specific tool/string -> "search"; a threat CATEGORY (ransomware, lateral movement) -> "csv-timeline".
- Vague but real requests are NOT unclear -> "scan": "analyze", "scan", "go", "check it",
  "what's suspicious", "run it".
- Reserve "unclear" strictly for genuine nonsense.

When intent is "scan" or "refine", also return:
- command: "csv-timeline" | "search" | "logon-summary" | "eid-metrics"
    csv-timeline = general threat detection timeline (default)
    search       = keyword hunt (a specific tool/string: mimikatz, lsass, psexec...)
    logon-summary= logon/logoff/authentication activity
    eid-metrics  = event-ID frequency statistics
- min_level (optional): "informational" | "low" | "medium" | "high" | "critical"
- timeline_start / timeline_end (optional): "YYYY-MM-DD"
- keyword (optional, REQUIRED for search)
- include_computer (optional): a specific computer name

Mapping rules:
- a named tool/string  -> command "search", keyword = that string
- logins/authentication -> "logon-summary"
- event statistics / most common events -> "eid-metrics"
- "suspicious"/"critical events"/"threats"/otherwise -> "csv-timeline"
- "critical" -> min_level "critical"; "high" -> "high"; "medium" -> "medium"
- "top/most suspicious" -> csv-timeline with min_level "high"

Examples:
{"intent":"scan","command":"csv-timeline","min_level":"high"}
{"intent":"scan","command":"search","keyword":"mimikatz"}   // from "search mimikat"
{"intent":"refine","command":"csv-timeline","min_level":"critical","include_computer":"DC01"}
{"intent":"ask"}
{"intent":"unclear"}   // from "uhefcgewgcuyerg"
"""


def route(message: str, last_scan: Optional[dict] = None) -> RouteResult:
    # Deterministic gate first — catches gibberish/numbers regardless of the model.
    if is_unintelligible(message):
        return RouteResult(intent="unclear", via="guard")

    has_prior = last_scan is not None
    context = (
        f"\nA previous scan EXISTS (command={last_scan.get('command')}, "
        f"params={last_scan.get('params')}). 'refine' and 'ask' are valid.\n"
        if has_prior
        else "\nNO previous scan yet. Intent must be 'scan'.\n"
    )
    try:
        client, model = _get_client()
        resp = client.chat.completions.create(
            model=model,
            messages=[
                {"role": "system", "content": _ROUTER_SYSTEM + context},
                {"role": "user", "content": message},
            ],
            temperature=0,
            max_tokens=512,
            response_format={"type": "json_object"},
        )
        raw = resp.choices[0].message.content or ""
        logger.info("Router raw: %s", raw)
        data = json.loads(_extract_json(raw))
        return _route_from_data(data, message, last_scan)
    except Exception as e:
        logger.warning("Router LLM failed (%s) — using deterministic fallback.", e)
        return _fallback_route(message, last_scan)


def _route_from_data(data: dict, message: str, last_scan: Optional[dict]) -> RouteResult:
    intent = str(data.get("intent", "scan")).lower()
    if intent not in ("scan", "refine", "ask", "unclear"):
        intent = "scan"

    if intent == "unclear":
        return RouteResult(intent="unclear")
    if last_scan is None and intent != "scan":
        intent = "scan"  # can't refine/ask with nothing scanned yet

    if intent == "ask":
        return RouteResult(intent="ask")

    # scan / refine → build params, merging onto the prior scan for 'refine'.
    base: dict = {}
    if intent == "refine" and last_scan and last_scan.get("params"):
        base = dict(last_scan["params"])

    def pick(key: str) -> Optional[str]:
        val = data.get(key)
        return val if val not in (None, "") else base.get(key)

    command = (data.get("command") or base.get("command") or "csv-timeline")
    try:
        command_enum = HayabusaCommand(command)
    except ValueError:
        command_enum = HayabusaCommand.csv_timeline

    min_level = pick("min_level")
    if min_level and min_level.lower() not in _VALID_LEVELS:
        min_level = None

    params = HayabusaParams(
        command=command_enum,
        min_level=min_level.lower() if min_level else None,
        timeline_start=pick("timeline_start"),
        timeline_end=pick("timeline_end"),
        keyword=pick("keyword"),
        include_computer=pick("include_computer"),
    )

    if command_enum == HayabusaCommand.search and not (params.keyword or "").strip():
        return RouteResult(
            intent=intent,
            params=params,
            clarification="What keyword or tool name should I search for?",
        )
    return RouteResult(intent=intent, params=params)


# ── deterministic fallback (no model) ─────────────────────────────────────────

_TOOL_HINTS = re.compile(
    r"\b(mimikatz|lsass|psexec|powershell|cobalt|rundll32|wmic|certutil|"
    r"bloodhound|sharphound|procdump|netcat|ntds)\b",
    re.IGNORECASE,
)
_QUESTION_HINTS = re.compile(
    r"\b(why|what|which|who|how|explain|summar|tell me|meaning|mean|describe|"
    r"should i|next step|recommend|is this)\b",
    re.IGNORECASE,
)


# Vocabulary the gate recognizes (request words + DFIR/security terms + tool names).
# A token counts as understood if it's here OR within a small edit distance of one,
# which lets misspellings through (minikat→mimikatz) while rejecting true gibberish.
_VOCAB = {
    # request / connective words
    "show", "me", "find", "search", "for", "scan", "analyze", "analyse", "check",
    "run", "give", "get", "list", "tell", "what", "whats", "why", "which", "who",
    "how", "when", "where", "is", "are", "the", "of", "on", "in", "with", "and",
    "or", "to", "from", "any", "all", "some", "more", "most", "first", "next",
    "this", "that", "these", "it", "do", "does", "please", "go", "only", "just",
    "critical", "high", "medium", "low", "level", "severity", "top", "summary",
    "report", "explain", "help",
    # DFIR / security terms
    "suspicious", "threat", "threats", "malicious", "attack", "attacks", "event",
    "events", "log", "logs", "logon", "login", "logoff", "auth", "authentication",
    "credential", "credentials", "host", "hosts", "computer", "machine", "user",
    "users", "account", "accounts", "process", "network", "connection", "file",
    "registry", "powershell", "command", "activity", "alert", "alerts", "detection",
    "detections", "timeline", "ransomware", "malware", "mimikatz", "psexec", "rubeus",
    "kerberoast", "kerberoasting", "kerberos", "dcsync", "ntds", "lsass", "cobalt",
    "strike", "beacon", "lateral", "movement", "persistence", "privilege",
    "escalation", "execution", "exfiltration", "exfil", "recon", "reconnaissance",
    "discovery", "phishing", "backdoor", "webshell", "mshta", "certutil", "bitsadmin",
    "wmic", "rundll32", "golden", "silver", "ticket", "hash", "dump", "sid", "ldap",
    "bloodhound", "sharphound", "impacket", "evtx", "sysmon", "security", "mitre",
    "ioc", "iocs", "tool", "domain", "controller", "active", "directory", "adcs",
}


def _lev(a: str, b: str) -> int:
    """Levenshtein edit distance."""
    if a == b:
        return 0
    if len(a) < len(b):
        a, b = b, a
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


def _recognized(tok: str) -> bool:
    """A token is understood if it's known or a near-miss (misspelling) of a known term."""
    if tok in _VOCAB:
        return True
    if len(tok) <= 2:
        return False  # too short to fuzzy-match safely
    thresh = 1 if len(tok) <= 5 else 2
    return any(abs(len(w) - len(tok)) <= thresh and _lev(tok, w) <= thresh for w in _VOCAB)


def is_unintelligible(message: str) -> bool:
    """Deterministic pre-gate (independent of the model): reject pure numbers/symbols
    and short inputs where NOTHING resembles a request or a DFIR term. Misspellings
    pass (via edit distance); multi-word phrases are deferred to the model."""
    s = message.strip()
    tokens = re.findall(r"[a-z]+", s.lower())
    if not re.search(r"[a-zA-Z]", s):
        return True  # pure numbers / symbols, e.g. "12345", "###"
    if any(_recognized(t) for t in tokens):
        return False  # at least one understood term
    return len(tokens) <= 2  # 1–2 unrecognized tokens = gibberish; longer → let model judge


def _fallback_route(message: str, last_scan: Optional[dict]) -> RouteResult:
    text = message.lower()

    # Question about existing results?
    if last_scan is not None and _QUESTION_HINTS.search(text) and "scan" not in text:
        return RouteResult(intent="ask", via="fallback")

    intent = "refine" if last_scan is not None and any(
        w in text for w in ("only", "just", "narrow", "filter", "instead", "also")
    ) else "scan"

    base: dict = dict(last_scan["params"]) if (intent == "refine" and last_scan and last_scan.get("params")) else {}

    # command
    tool = _TOOL_HINTS.search(message)
    if tool or "search for" in text or text.startswith("search"):
        command = HayabusaCommand.search
        keyword = tool.group(0) if tool else _guess_keyword(message)
    elif any(w in text for w in ("logon", "login", "log in", "authentication", "auth", "sign in")):
        command = HayabusaCommand.logon_summary
        keyword = None
    elif any(w in text for w in ("statistic", "most common", "frequency", "event id", "eid", "how many events")):
        command = HayabusaCommand.eid_metrics
        keyword = None
    else:
        command = HayabusaCommand(base.get("command", "csv-timeline"))
        keyword = base.get("keyword")

    # min_level
    min_level = base.get("min_level")
    for lvl in ("critical", "high", "medium", "low", "informational"):
        if lvl in text:
            min_level = lvl
            break
    if min_level is None and any(w in text for w in ("suspicious", "threat", "malicious")):
        min_level = "high"

    params = HayabusaParams(
        command=command,
        min_level=min_level,
        keyword=keyword,
        include_computer=base.get("include_computer"),
        timeline_start=base.get("timeline_start"),
        timeline_end=base.get("timeline_end"),
    )
    if command == HayabusaCommand.search and not (params.keyword or "").strip():
        return RouteResult(intent=intent, params=params, via="fallback",
                           clarification="What keyword or tool name should I search for?")
    return RouteResult(intent=intent, params=params, via="fallback")


def _guess_keyword(message: str) -> Optional[str]:
    m = re.search(r"(?:search(?:\s+for)?|find|look for)\s+([\"']?)([\w.\-]+)\1", message, re.IGNORECASE)
    return m.group(2) if m else None


# ── answering ─────────────────────────────────────────────────────────────────

_ANSWER_SYSTEM = """
You are EY-chatAgentX, a senior Windows DFIR analyst assistant. The user has run a
detection scan; a JSON SUMMARY of its results is provided. Help them understand and
act on it. Refer to the tooling only as "EY-chatAgentX" or "the detection engine" —
never name any third-party engine.

You MAY:
- Answer from the SUMMARY (counts, levels, rules, hosts, time range, notable events,
  and especially `mitre_tactics` — the ATT&CK tactic spread that describes the SHAPE
  of the activity regardless of the specific tool involved).
- Use the tactic spread to reason about what KIND of attack this is (e.g. Credential
  Access + Lateral Movement suggests hands-on-keyboard intrusion), not just the named tool.
- Add general DFIR knowledge (explain event IDs, MITRE ATT&CK techniques, what tools
  like mimikatz/psexec do, why a detection matters).
- Suggest concrete next investigative steps, framed as hypotheses to verify.

You MUST:
- Ground every data-specific claim (numbers, hostnames, rule names, timestamps)
  ONLY in the SUMMARY. Never invent counts or hosts that aren't there.
- Clearly separate what the DATA shows from general knowledge and from your
  interpretation ("the data shows… / in general… / I'd suggest checking…").
- If the SUMMARY doesn't contain something, say so and suggest how to get it
  (e.g. a refined scan or keyword search).
- Be concise and practical. No preamble like "As an AI".
"""


def answer_question(message: str, summary: Optional[dict], history: Optional[list[dict]] = None) -> str:
    if not summary:
        return ("I don't have any scan results to reason over yet. Ask me to run a scan "
                "first (e.g. \"show me the most suspicious events\").")

    summary_text = json.dumps(summary, indent=2, ensure_ascii=False)
    convo: list[dict] = [{"role": "system", "content": _ANSWER_SYSTEM}]
    for turn in (history or [])[-6:]:
        if turn.get("role") in ("user", "assistant") and turn.get("content"):
            convo.append({"role": turn["role"], "content": turn["content"]})
    convo.append({
        "role": "user",
        "content": f"SCAN SUMMARY:\n{summary_text}\n\nQUESTION: {message}",
    })

    try:
        client, model = _get_client()
        resp = client.chat.completions.create(
            model=model, messages=convo, temperature=0.3, max_tokens=800,
        )
        raw = resp.choices[0].message.content or ""
        cleaned = re.sub(r"<think>.*?</think>", "", raw, flags=re.DOTALL).strip()
        return cleaned or _deterministic_answer(summary)
    except Exception as e:
        logger.warning("Answerer LLM failed (%s) — deterministic readout.", e)
        return _deterministic_answer(summary)


def _deterministic_answer(summary: dict) -> str:
    """No-model fallback: a plain readout of the summary so the demo still responds."""
    lines = ["(Model endpoint unavailable — here's a direct readout of the results.)", ""]
    lines.append(f"Total events: {summary.get('total_events', 0)}")
    lc = summary.get("level_counts") or {}
    if lc:
        lines.append("By severity: " + ", ".join(f"{k}={v}" for k, v in lc.items()))
    tr = summary.get("time_range") or {}
    if tr.get("start"):
        lines.append(f"Time range: {tr.get('start')} → {tr.get('end')}")
    top = summary.get("top_rules") or []
    if top:
        lines.append("Top detections:")
        lines += [f"  - {r['rule']} ({r['count']})" for r in top[:5]]
    hosts = summary.get("top_computers") or []
    if hosts:
        lines.append("Most-affected hosts: " + ", ".join(f"{h['computer']} ({h['count']})" for h in hosts[:5]))
    return "\n".join(lines)
