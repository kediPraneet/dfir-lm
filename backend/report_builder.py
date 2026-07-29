"""
Generates a structured, consulting-style HTML report for a job.

Inputs: the stored scan summary, the timeline CSV, and the analysis conversation.
The report is built fresh here (it is not derived from any engine's own HTML).

Style rules enforced throughout this file:
  - no use of the words "threat intelligence", the engine name, or "AI generated"
  - no em dash character anywhere in generated copy
  - professional typography (web fonts with a system fallback)
"""
from __future__ import annotations

import csv
import html
import re
from pathlib import Path
from typing import Any, Optional

from backend import db, storage, summarizer

_LEVEL_ORDER = ["critical", "high", "medium", "low", "informational"]
_LEVEL_RANK = {lvl: i for i, lvl in enumerate(_LEVEL_ORDER)}
_LEVEL_NORMALIZE = {
    "critical": "critical", "crit": "critical", "high": "high",
    "medium": "medium", "med": "medium", "low": "low",
    "informational": "informational", "info": "informational",
}
_LEVEL_COLOR = {
    "critical": "#8b1a1a", "high": "#b5561b", "medium": "#9a7d0a",
    "low": "#2f6f3e", "informational": "#5a6673",
}

# Consulting-style recommendation per observed ATT&CK tactic.
_TACTIC_RECS = {
    "Credential Access": "Prioritise the investigation of credential access activity. Review "
        "authentication records on the affected systems and rotate any credentials that may have "
        "been exposed.",
    "Defense Evasion": "Examine evidence of defensive evasion, such as log clearing or process "
        "manipulation, which may indicate an effort to conceal activity. Corroborate findings "
        "against independent telemetry where available.",
    "Lateral Movement": "Assess the potential for lateral movement to adjacent systems. Review "
        "remote authentication and administrative share usage originating from the affected host.",
    "Command and Control": "Investigate outbound network activity for signs of command and control "
        "communication. Consider isolating the affected host pending confirmation.",
    "Execution": "Review the execution of the flagged processes and scripts to establish intent "
        "and the initial delivery mechanism.",
    "Persistence": "Enumerate persistence mechanisms on the affected systems, including services, "
        "scheduled tasks and registry run keys, and remove any that are confirmed malicious.",
    "Privilege Escalation": "Determine whether elevated privileges were obtained and identify the "
        "account or mechanism involved.",
    "Discovery": "Review reconnaissance activity to understand the scope of information gathered by "
        "the actor.",
}


# ── helpers ───────────────────────────────────────────────────────────────────

def _esc(value: Any) -> str:
    return html.escape(str(value if value is not None else ""))


def _norm(level: str) -> Optional[str]:
    return _LEVEL_NORMALIZE.get((level or "").strip().lower())


def _md(text: str) -> str:
    """Minimal inline formatting for the conversation log: bold and line breaks."""
    out = _esc(text)
    out = re.sub(r"\*\*(.+?)\*\*", r"<strong>\1</strong>", out)
    out = re.sub(r"\*(.+?)\*", r"<em>\1</em>", out)
    return out.replace("\n", "<br>")


def _badge(level: str) -> str:
    color = _LEVEL_COLOR.get(level, "#5a6673")
    return (f'<span class="badge" style="background:{color}1a;color:{color};'
            f'border:1px solid {color}55;">{_esc(level.capitalize())}</span>')


def _read_rows(csv_path: Optional[str], limit: int = 5000) -> list[dict]:
    if not csv_path or not Path(csv_path).exists():
        return []
    rows: list[dict] = []
    with Path(csv_path).open(newline="", encoding="utf-8", errors="replace") as fh:
        for i, row in enumerate(csv.DictReader(fh)):
            if i >= limit:
                break
            rows.append(row)
    return rows


def _priority_rows(rows: list[dict], cap: int = 120) -> list[dict]:
    """Critical and high rows first, ordered by severity then time."""
    scored = []
    for r in rows:
        lvl = _norm(r.get("Level", ""))
        if lvl in ("critical", "high"):
            scored.append((_LEVEL_RANK.get(lvl, 9), r.get("Timestamp", ""), lvl, r))
    scored.sort(key=lambda x: (x[0], x[1]))
    return [(lvl, r) for _, _, lvl, r in scored[:cap]]


# ── section builders ──────────────────────────────────────────────────────────

def _severity_bars(summary: dict) -> str:
    counts = summary.get("level_counts") or {}
    total = sum(counts.values()) or 1
    rows = ""
    for lvl in _LEVEL_ORDER:
        n = counts.get(lvl, 0)
        if not n:
            continue
        pct = round(n / total * 100)
        color = _LEVEL_COLOR[lvl]
        rows += (
            f'<div class="bar-row"><div class="bar-label">{lvl.capitalize()}</div>'
            f'<div class="bar-track"><div class="bar-fill" style="width:{pct}%;background:{color};"></div></div>'
            f'<div class="bar-val">{n}</div></div>'
        )
    return rows or '<p class="muted">No detections were recorded.</p>'


def _exec_summary(summary: dict, n_files: int) -> str:
    counts = summary.get("level_counts") or {}
    total = summary.get("total_events", 0)
    crit, high = counts.get("critical", 0), counts.get("high", 0)
    hosts = summary.get("top_computers") or []
    tactics = [t["tactic"] for t in (summary.get("mitre_tactics") or [])]
    top_rules = summary.get("top_rules") or []

    parts = [
        f"This report presents the findings of a Windows event log analysis performed across "
        f"{n_files} log file{'s' if n_files != 1 else ''}."
    ]
    if total:
        sentence = f"The analysis identified {total} detections"
        sev = []
        if crit:
            sev.append(f"{crit} of critical severity")
        if high:
            sev.append(f"{high} of high severity")
        if sev:
            sentence += ", including " + " and ".join(sev)
        sentence += "."
        parts.append(sentence)
    else:
        parts.append("The analysis did not record any rule based detections for the material reviewed.")
    if hosts:
        parts.append(f"Activity was concentrated on the system {hosts[0]['computer']}.")
    if tactics:
        parts.append("The observed behaviour aligns with the following adversary tactics: "
                     + ", ".join(tactics) + ".")
    if top_rules:
        parts.append(f"The most prominent detection was \"{top_rules[0]['rule']}\".")
    parts.append("Priority findings and recommended actions are set out in the sections that follow.")
    return " ".join(_esc(p) if "\"" not in p else p.replace("\"", "&quot;") for p in parts)


def _recommendations(summary: dict) -> list[str]:
    tactics = [t["tactic"] for t in (summary.get("mitre_tactics") or [])]
    recs = [_TACTIC_RECS[t] for t in tactics if t in _TACTIC_RECS]
    # Always applicable closing guidance.
    recs.append("Preserve forensic copies of the affected systems and the relevant event logs to "
                "support any subsequent investigation.")
    recs.append("Extend log collection to domain controllers and adjacent systems to establish the "
                "full scope of activity, in particular where authentication events are relevant.")
    return recs


# ── main ──────────────────────────────────────────────────────────────────────

def build(job_id: str, exact_level: Optional[str] = None) -> bytes:
    """Build the report over the full detection timeline, or (exact_level set) over just
    that one severity tier — the client-facing 'shown' report mirroring the shown CSV."""
    # Always report on the detection timeline, not a later narrow scan.
    scan = db.latest_timeline_scan(job_id) or db.latest_scan(job_id)
    summary: dict = {}
    csv_path = None
    command = "analysis"
    created = ""
    if scan:
        command = scan.get("command", "analysis")
        csv_path = scan.get("csv_path")
        created = scan.get("created_at", "")
        summary = scan.get("summary") or {}
    tier = _norm(exact_level) if exact_level else None
    # A tier view recomputes the summary + rows for just that severity.
    if csv_path and tier:
        summary = summarizer.summarize(csv_path, command, exact_level=tier)
    elif not summary and csv_path:
        summary = summarizer.summarize(csv_path, command)

    n_files = len(storage.list_evtx_files(job_id))
    rows = _read_rows(csv_path)
    if tier:
        rows = [r for r in rows if _norm(r.get("Level", "")) == tier]
    ref = job_id[:8].upper()
    scope = f"{tier.capitalize()} severity view" if tier else "Full detection timeline"
    tr = summary.get("time_range") or {}
    span = ""
    if tr.get("start"):
        span = f"{tr['start']} to {tr.get('end') or tr['start']}"

    # detailed table: for a tier view show that tier's rows; otherwise critical/high priority.
    detail = [(tier, r) for r in rows[:120]] if tier else _priority_rows(rows)
    detail_html = ""
    for lvl, r in detail:
        detail_html += (
            "<tr>"
            f"<td class='mono'>{_esc(r.get('Timestamp'))}</td>"
            f"<td>{_badge(lvl)}</td>"
            f"<td>{_esc(r.get('RuleTitle'))}</td>"
            f"<td class='mono'>{_esc(r.get('Computer'))}</td>"
            f"<td class='mono'>{_esc(r.get('EventID'))}</td>"
            "</tr>"
        )
    if not detail_html:
        detail_html = "<tr><td colspan='5' class='muted'>No critical or high severity events were recorded.</td></tr>"

    # tactics
    tactics_html = "".join(
        f"<li><span class='tac'>{_esc(t['tactic'])}</span><span class='muted'>{t['count']} detection"
        f"{'s' if t['count'] != 1 else ''}</span></li>"
        for t in (summary.get("mitre_tactics") or [])
    ) or "<li class='muted'>No tactic mapping was produced.</li>"

    # top rules
    rules_html = "".join(
        f"<tr><td>{_esc(r['rule'])}</td><td class='num'>{r['count']}</td></tr>"
        for r in (summary.get("top_rules") or [])
    ) or "<tr><td colspan='2' class='muted'>None.</td></tr>"

    # hosts
    hosts_html = "".join(
        f"<tr><td class='mono'>{_esc(h['computer'])}</td><td class='num'>{h['count']}</td></tr>"
        for h in (summary.get("top_computers") or [])
    ) or "<tr><td colspan='2' class='muted'>None.</td></tr>"

    # recommendations
    recs_html = "".join(f"<li>{_esc(r)}</li>" for r in _recommendations(summary))

    total = summary.get("total_events", 0)
    counts = summary.get("level_counts") or {}
    stat_cards = "".join(
        f"<div class='stat'><div class='stat-n'>{v}</div><div class='stat-l'>{k.capitalize()}</div></div>"
        for k, v in [("total", total)] + [(lvl, counts.get(lvl, 0)) for lvl in ("critical", "high", "medium")]
    )

    return _document(
        ref=ref, created=created, n_files=n_files, span=span, command=command, scope=scope,
        exec_summary=_exec_summary(summary, n_files),
        stat_cards=stat_cards,
        severity_bars=_severity_bars(summary),
        tactics_html=tactics_html, rules_html=rules_html, hosts_html=hosts_html,
        detail_html=detail_html, recs_html=recs_html,
        detail_count=len(detail),
    ).encode("utf-8")


def _document(**k: Any) -> str:
    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Windows Event Log Analysis {k['ref']}</title>
<link rel="preconnect" href="https://fonts.googleapis.com">
<link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
<link href="https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700&family=Source+Serif+4:opsz,wght@8..60,500;8..60,600&display=swap" rel="stylesheet">
<style>
  :root {{
    --ink:#1b2430; --muted:#697586; --line:#e3e5e2; --navy:#0d2340; --gold:#b08a3e;
    --paper:#ffffff; --wash:#f4f4f1;
  }}
  * {{ box-sizing:border-box; }}
  body {{ margin:0; background:var(--wash); color:var(--ink);
    font-family:'Inter',-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,Helvetica,Arial,sans-serif;
    font-size:15px; line-height:1.62; -webkit-font-smoothing:antialiased; }}
  .sheet {{ max-width:920px; margin:32px auto; background:var(--paper);
    box-shadow:0 1px 3px rgba(16,24,40,.08),0 12px 40px rgba(16,24,40,.06); }}
  .serif {{ font-family:'Source Serif 4',Georgia,'Times New Roman',serif; }}

  .cover {{ background:var(--navy); color:#fff; padding:56px 60px 44px; position:relative; }}
  .cover:after {{ content:""; position:absolute; left:0; bottom:0; height:4px; width:100%; background:var(--gold); }}
  .brand {{ font-weight:700; letter-spacing:.14em; text-transform:uppercase; font-size:12px; color:var(--gold); }}
  .cover h1 {{ font-size:34px; line-height:1.18; margin:16px 0 10px; font-weight:600; }}
  .cover p {{ margin:0; color:#c4cdda; font-size:14px; }}
  .meta {{ display:flex; flex-wrap:wrap; gap:26px; margin-top:26px; padding-top:22px; border-top:1px solid rgba(255,255,255,.16); }}
  .meta div span {{ display:block; font-size:11px; letter-spacing:.08em; text-transform:uppercase; color:#8fa0b5; }}
  .meta div b {{ font-weight:600; font-size:14px; color:#fff; }}

  .body {{ padding:14px 60px 40px; }}
  section {{ padding:30px 0; border-bottom:1px solid var(--line); }}
  section:last-child {{ border-bottom:0; }}
  h2 {{ font-size:12px; letter-spacing:.12em; text-transform:uppercase; color:var(--gold); margin:0 0 4px; font-weight:700; }}
  h2 + .h {{ font-family:'Source Serif 4',Georgia,serif; font-size:21px; font-weight:600; margin:0 0 16px; color:var(--navy); }}
  p {{ margin:0 0 12px; }}
  .muted {{ color:var(--muted); }}

  .stats {{ display:flex; gap:14px; margin:6px 0 4px; }}
  .stat {{ flex:1; background:var(--wash); border:1px solid var(--line); border-radius:8px; padding:16px 18px; }}
  .stat-n {{ font-size:28px; font-weight:700; color:var(--navy); font-family:'Source Serif 4',serif; }}
  .stat-l {{ font-size:12px; letter-spacing:.06em; text-transform:uppercase; color:var(--muted); margin-top:2px; }}

  .bar-row {{ display:flex; align-items:center; gap:14px; margin:9px 0; }}
  .bar-label {{ width:110px; font-size:13px; color:var(--ink); }}
  .bar-track {{ flex:1; height:9px; background:#eef0ee; border-radius:6px; overflow:hidden; }}
  .bar-fill {{ height:100%; border-radius:6px; }}
  .bar-val {{ width:44px; text-align:right; font-variant-numeric:tabular-nums; color:var(--muted); font-size:13px; }}

  table {{ width:100%; border-collapse:collapse; font-size:13.5px; }}
  th {{ text-align:left; font-weight:600; color:var(--navy); background:var(--wash);
    border-bottom:1px solid var(--line); padding:9px 12px; font-size:11px; letter-spacing:.06em; text-transform:uppercase; }}
  td {{ padding:9px 12px; border-bottom:1px solid var(--line); vertical-align:top; }}
  tr:last-child td {{ border-bottom:0; }}
  .num, .mono {{ font-variant-numeric:tabular-nums; }}
  .mono {{ font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace; font-size:12.5px; color:#33404f; }}
  td.num {{ text-align:right; width:70px; color:var(--navy); font-weight:600; }}
  .badge {{ display:inline-block; padding:2px 9px; border-radius:20px; font-size:11px; font-weight:600; letter-spacing:.02em; }}

  .cols {{ display:grid; grid-template-columns:1fr 1fr; gap:34px; }}
  ul.tactics {{ list-style:none; margin:0; padding:0; }}
  ul.tactics li {{ display:flex; justify-content:space-between; padding:8px 0; border-bottom:1px solid var(--line); }}
  ul.tactics li:last-child {{ border-bottom:0; }}
  .tac {{ font-weight:600; color:var(--navy); }}
  ol.recs {{ margin:0; padding-left:20px; }}
  ol.recs li {{ margin:0 0 10px; }}

  .turn {{ margin:0 0 14px; }}
  .turn .role {{ font-size:11px; letter-spacing:.08em; text-transform:uppercase; color:var(--muted); margin-bottom:3px; }}
  .turn .msg {{ padding:11px 15px; border-radius:8px; font-size:13.5px; }}
  .turn.q .msg {{ background:var(--navy); color:#eef2f7; }}
  .turn.a .msg {{ background:var(--wash); border:1px solid var(--line); }}

  .foot {{ padding:22px 60px 40px; color:var(--muted); font-size:12px; display:flex; justify-content:space-between; border-top:1px solid var(--line); }}
  @media (max-width:640px) {{
    .cover,.body,.foot {{ padding-left:26px; padding-right:26px; }}
    .cols {{ grid-template-columns:1fr; gap:22px; }}
    .stats {{ flex-wrap:wrap; }} .stat {{ min-width:44%; }}
  }}
  @media print {{
    /* margin:0 leaves no room for the browser's own date/title/URL header+footer, so
       Save-as-PDF comes out clean. Content keeps its own padding for breathing room. */
    @page {{ margin: 0; }}
    body {{ background:#fff; }}
    .sheet {{ box-shadow:none; margin:0; max-width:100%; }}
    .body {{ padding-top: 8mm; padding-bottom: 12mm; }}
    section {{ page-break-inside: avoid; }}
  }}
</style>
</head>
<body>
<div class="sheet">
  <header class="cover">
    <div class="brand">EY-chatAgentX</div>
    <h1 class="serif">Windows Event Log Analysis Report</h1>
    <p>Prepared for internal review and investigative follow up.</p>
    <div class="meta">
      <div><span>Reference</span><b>{k['ref']}</b></div>
      <div><span>Date of analysis</span><b>{_esc(k['created']) or 'Not recorded'}</b></div>
      <div><span>Log files reviewed</span><b>{k['n_files']}</b></div>
      <div><span>Scope</span><b>{_esc(k['scope'])}</b></div>
      <div><span>Period covered</span><b>{_esc(k['span']) or 'Not available'}</b></div>
    </div>
  </header>

  <div class="body">
    <section>
      <h2>Section 01</h2><div class="h">Executive summary</div>
      <p>{k['exec_summary']}</p>
      <div class="stats">{k['stat_cards']}</div>
    </section>

    <section>
      <h2>Section 02</h2><div class="h">Scope and approach</div>
      <p>The material reviewed comprised {k['n_files']} Windows event log file{'' if k['n_files']==1 else 's'}.
      Records were processed against a curated library of detection rules mapped to the MITRE ATT&amp;CK
      framework, and the resulting findings were consolidated for review. The analysis is limited to the
      evidence contained within the material supplied and reflects the state of that material at the time
      of review.</p>
    </section>

    <section>
      <h2>Section 03</h2><div class="h">Findings overview</div>
      <p class="muted">Distribution of detections by severity.</p>
      {k['severity_bars']}
    </section>

    <section>
      <div class="cols">
        <div>
          <h2>Section 04</h2><div class="h">Adversary tactics observed</div>
          <ul class="tactics">{k['tactics_html']}</ul>
        </div>
        <div>
          <h2>Section 05</h2><div class="h">Most affected systems</div>
          <table><thead><tr><th>System</th><th style="text-align:right">Detections</th></tr></thead>
          <tbody>{k['hosts_html']}</tbody></table>
        </div>
      </div>
    </section>

    <section>
      <h2>Section 06</h2><div class="h">Detection inventory</div>
      <table><thead><tr><th>Detection</th><th style="text-align:right">Count</th></tr></thead>
      <tbody>{k['rules_html']}</tbody></table>
    </section>

    <section>
      <h2>Section 07</h2><div class="h">Priority findings</div>
      <p class="muted">Critical and high severity events, ordered by severity. Showing {k['detail_count']} record{'' if k['detail_count']==1 else 's'}.</p>
      <table><thead><tr><th>Timestamp</th><th>Severity</th><th>Detection</th><th>System</th><th>Event</th></tr></thead>
      <tbody>{k['detail_html']}</tbody></table>
    </section>

    <section>
      <h2>Section 08</h2><div class="h">Recommended actions</div>
      <ol class="recs">{k['recs_html']}</ol>
    </section>
  </div>

  <div class="foot">
    <span>EY-chatAgentX</span>
    <span>Confidential. For internal use only.</span>
  </div>
</div>
</body>
</html>"""
