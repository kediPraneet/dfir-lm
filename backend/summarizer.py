"""
Turn a Hayabusa timeline CSV into a compact, bounded JSON summary.

This summary — not the raw CSV — is what the LLM reasons over when the analyst
asks follow-up questions, so it must stay small enough to inline in a prompt
while carrying the facts that matter: how many alerts, at what severity, which
rules fired, which hosts are worst, the time window, the **MITRE ATT&CK tactic
spread** (the "shape" of the activity, technique-agnostic), and a few notable
rows. The tactic spread is what lets the agent triage an unknown client's logs
regardless of which specific tool/technique is present.

Deterministic, stdlib-only (csv). Defensive about which columns exist, so it
also produces a sane (if generic) summary for search / eid-metrics output.
Requires the csv-timeline `verbose` profile for the MITRE columns.
"""
from __future__ import annotations

import csv
import re
from collections import Counter
from pathlib import Path
from typing import Any, Optional

# csv-timeline 'verbose' profile columns (config/profiles.yaml).
_LEVEL_COL = "Level"
_RULE_COL = "RuleTitle"
_COMPUTER_COL = "Computer"
_TIME_COL = "Timestamp"
_EID_COL = "EventID"
_CHANNEL_COL = "Channel"
_MITRE_COL = "MitreTactics"
_TAG_COL = "MitreTags"

# Hayabusa may render Level full ("critical") or short ("crit"); normalize both.
_LEVEL_NORMALIZE = {
    "critical": "critical", "crit": "critical",
    "high": "high",
    "medium": "medium", "med": "medium",
    "low": "low",
    "informational": "informational", "info": "informational",
}
_LEVEL_ORDER = ["critical", "high", "medium", "low", "informational"]

# Hayabusa abbreviates ATT&CK tactics; expand for readability.
# Authoritative vocabulary: config/mitre_tactics.txt (tag_output_str column).
# Note: Hayabusa labels Defense Evasion as "Stealth".
_TACTIC_NAMES = {
    "Recon": "Reconnaissance", "ResDev": "Resource Development",
    "InitAccess": "Initial Access", "Exec": "Execution", "Persis": "Persistence",
    "PrivEsc": "Privilege Escalation", "Stealth": "Defense Evasion",
    "DefImpair": "Defense Impairment", "CredAccess": "Credential Access",
    "Disc": "Discovery", "LatMov": "Lateral Movement", "Collect": "Collection",
    "C2": "Command and Control", "Exfil": "Exfiltration", "Impact": "Impact",
}

# Hayabusa joins multiple tactic/tag values with " ¦ "; be liberal about it.
_MULTI_SPLIT = re.compile(r"\s*¦\s*|\s*[,;|/]\s*")

_TOP_N = 10
_NOTABLE_N = 5
_MAX_ROWS = 500_000  # safety cap on rows scanned


def _norm_level(raw: str) -> Optional[str]:
    return _LEVEL_NORMALIZE.get((raw or "").strip().lower())


def _split_multi(raw: str) -> list[str]:
    return [p.strip() for p in _MULTI_SPLIT.split((raw or "").strip()) if p.strip()]


_LEVEL_RANK = {lvl: i for i, lvl in enumerate(_LEVEL_ORDER)}  # 0=critical ... 4=informational


def summarize(csv_path: str | Path, command: str = "csv-timeline",
              min_level: Optional[str] = None, exact_level: Optional[str] = None) -> dict[str, Any]:
    """Summarize the CSV. A 'view' over the full timeline computed in Python:
    - exact_level: count ONLY that severity tier (e.g. 'low' -> just low).
    - min_level:   count that severity floor and ABOVE (more severe).
    exact_level takes precedence when both are given."""
    csv_path = Path(csv_path)
    if not csv_path.exists():
        return {"command": command, "error": "No output file was produced.", "total_events": 0}

    exact = _norm_level(exact_level) if exact_level else None
    floor = _LEVEL_RANK.get((min_level or "").strip().lower()) if min_level else None

    level_counts: Counter[str] = Counter()
    rule_counts: Counter[str] = Counter()
    computer_counts: Counter[str] = Counter()
    channel_counts: Counter[str] = Counter()
    tactic_counts: Counter[str] = Counter()
    technique_counts: Counter[str] = Counter()
    eid_counts: Counter[str] = Counter()
    notable: list[dict[str, str]] = []
    first_ts: Optional[str] = None
    last_ts: Optional[str] = None
    total = 0
    columns: list[str] = []

    with csv_path.open(newline="", encoding="utf-8", errors="replace") as fh:
        reader = csv.DictReader(fh)
        columns = reader.fieldnames or []
        has = {c: c in columns for c in
               (_LEVEL_COL, _RULE_COL, _COMPUTER_COL, _TIME_COL, _CHANNEL_COL, _MITRE_COL, _TAG_COL, _EID_COL)}

        for row in reader:
            level = _norm_level(row.get(_LEVEL_COL, "")) if has[_LEVEL_COL] else None
            # View filter: exact tier, or floor-and-above.
            if exact is not None:
                if level != exact:
                    continue
            elif floor is not None and (level is None or _LEVEL_RANK.get(level, 99) > floor):
                continue

            total += 1
            if total > _MAX_ROWS:
                break

            if has[_TIME_COL]:
                ts = (row.get(_TIME_COL) or "").strip()
                if ts:
                    if first_ts is None:
                        first_ts = ts
                    last_ts = ts

            if level:
                level_counts[level] += 1
            if has[_RULE_COL] and row.get(_RULE_COL):
                rule_counts[row[_RULE_COL].strip()] += 1
            if has[_COMPUTER_COL] and row.get(_COMPUTER_COL):
                computer_counts[row[_COMPUTER_COL].strip()] += 1
            if has[_CHANNEL_COL] and row.get(_CHANNEL_COL):
                channel_counts[row[_CHANNEL_COL].strip()] += 1
            if has[_MITRE_COL]:
                for t in _split_multi(row.get(_MITRE_COL, "")):
                    tactic_counts[_TACTIC_NAMES.get(t, t)] += 1
            if has[_TAG_COL]:
                for tag in _split_multi(row.get(_TAG_COL, "")):
                    technique_counts[tag] += 1
            if has[_EID_COL] and (row.get(_EID_COL) or "").strip():
                eid_counts[row[_EID_COL].strip()] += 1

            if level in ("critical", "high") and len(notable) < _NOTABLE_N:
                notable.append({
                    "timestamp": (row.get(_TIME_COL) or "").strip(),
                    "level": level,
                    "rule": (row.get(_RULE_COL) or "").strip(),
                    "computer": (row.get(_COMPUTER_COL) or "").strip(),
                    "event_id": (row.get(_EID_COL) or "").strip(),
                    "tactics": (row.get(_MITRE_COL) or "").strip(),
                })

    rare_rules = [r for r, c in rule_counts.items() if c == 1][:_TOP_N]

    summary: dict[str, Any] = {
        "command": command,
        "total_events": total,
        "columns": columns,
        "time_range": {"start": first_ts, "end": last_ts},
        "level_counts": {lvl: level_counts[lvl] for lvl in _LEVEL_ORDER if level_counts[lvl]},
        "mitre_tactics": [{"tactic": t, "count": c} for t, c in tactic_counts.most_common()],
        "mitre_techniques": [{"technique": t, "count": c} for t, c in technique_counts.most_common(_TOP_N)],
        "top_rules": [{"rule": r, "count": c} for r, c in rule_counts.most_common(_TOP_N)],
        "rare_rules": rare_rules,
        "top_computers": [{"computer": c, "count": n} for c, n in computer_counts.most_common(_TOP_N)],
        "channels": [{"channel": c, "count": n} for c, n in channel_counts.most_common(5)],
        "event_ids": [{"event_id": e, "count": n} for e, n in eid_counts.most_common(15)],
        "notable_events": notable,
    }
    if total > _MAX_ROWS:
        summary["truncated"] = True
    return summary


def summary_to_prompt(summary: dict[str, Any]) -> str:
    """Render a summary dict as a terse text block for the LLM context window."""
    import json
    return json.dumps(summary, indent=2, ensure_ascii=False)
