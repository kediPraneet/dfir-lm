import uuid
import logging
import os
from pathlib import Path
from typing import Optional
from dotenv import load_dotenv

load_dotenv(dotenv_path=Path(__file__).parent / ".env")

from fastapi import FastAPI, File, UploadFile, HTTPException, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import Response
from pydantic import BaseModel

from backend import config
from backend import storage
from backend import hayabusa_runner
from backend import llm_agent
from backend import db
from backend import summarizer
from backend import report_builder
from backend.models import (
    AnalyzeRequest,
    ChatRequest,
    ChatResponse,
    HayabusaParams,
    Intent,
    JobResponse,
    JobStatus,
    HayabusaCommand,
)

LOG_FILE = Path(__file__).parent.parent / "logs" / "agent.log"
LOG_FILE.parent.mkdir(exist_ok=True)

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s  %(levelname)-8s  %(name)s  %(message)s",
    handlers=[
        logging.StreamHandler(),
        logging.FileHandler(LOG_FILE, encoding="utf-8"),
    ],
)
logger = logging.getLogger(__name__)

app = FastAPI(title="Hayabusa Dashboard API", version="0.1.0")

app.add_middleware(
    CORSMiddleware,
    allow_origins=config.CORS_ORIGINS,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

config.JOBS_DIR.mkdir(parents=True, exist_ok=True)
db.init_db()


# ── helpers ──────────────────────────────────────────────────────────────────

def _validate_evtx(filename: str, size: int) -> None:
    if not filename.lower().endswith(".evtx"):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Only .evtx files are accepted. Got: {filename}",
        )
    if size > config.MAX_UPLOAD_BYTES:
        raise HTTPException(
            status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
            detail=f"File {filename} exceeds the {config.MAX_UPLOAD_BYTES // (1024*1024)} MB limit.",
        )


def _job_must_exist(job_id: str) -> None:
    if not storage.job_dir(job_id).exists():
        raise HTTPException(status_code=404, detail="Job not found")


# ── routes ───────────────────────────────────────────────────────────────────

@app.post("/api/jobs", response_model=JobResponse, status_code=status.HTTP_201_CREATED)
async def create_job(files: list[UploadFile] = File(...)):
    """Upload one or more .evtx files and create a scan job."""
    if not files:
        raise HTTPException(status_code=400, detail="At least one file is required.")

    job_id = str(uuid.uuid4())
    storage.create_job_dirs(job_id)

    for upload in files:
        data = await upload.read()
        _validate_evtx(upload.filename, len(data))
        # Sanitize filename — strip any path components
        safe_name = Path(upload.filename).name
        storage.save_upload(job_id, safe_name, data)

    db.create_job(job_id, evtx_count=len(files))
    logger.info("Job %s created with %d file(s)", job_id, len(files))

    return JobResponse(
        job_id=job_id,
        status=JobStatus.pending,
        message=f"{len(files)} file(s) uploaded. POST /api/jobs/{job_id}/chat to start.",
    )


# ── scan execution (shared by /chat and /analyze) ─────────────────────────────

def _execute_scan(job_id: str, params: HayabusaParams) -> dict:
    """Run Hayabusa, summarize on success, persist a scan row. Returns details."""
    logger.info("Job %s scanning: command=%s params=%s", job_id, params.command, params)
    db.set_job_status(job_id, JobStatus.running.value)
    result = hayabusa_runner.run(job_id, params)

    summary = None
    scan_id = None
    if result.success and result.csv_path:
        summary = summarizer.summarize(str(result.csv_path), params.command.value)
        scan_id = db.add_scan(
            job_id,
            params.command.value,
            params.model_dump(mode="json"),
            str(result.csv_path) if result.csv_path else None,
            str(result.report_path) if result.report_path else None,
            summary,
        )
    db.set_job_status(job_id, JobStatus.done.value if result.success else JobStatus.failed.value)
    return {"result": result, "summary": summary, "scan_id": scan_id}


def _describe_params(p: HayabusaParams) -> str:
    bits = []
    if p.min_level:
        bits.append(f"min_level={p.min_level}")
    if p.keyword:
        bits.append(f"keyword={p.keyword}")
    if p.include_computer:
        bits.append(f"computer={p.include_computer}")
    if p.timeline_start:
        bits.append(f"from {p.timeline_start}")
    if p.timeline_end:
        bits.append(f"to {p.timeline_end}")
    return ", ".join(bits) if bits else "no filters"


def _pivots(summary: dict) -> list[str]:
    """Concrete next steps derived from the detections — so the analyst never
    has to guess a keyword; the tool proposes the pivot from what it found."""
    out: list[str] = []
    hosts = summary.get("top_computers") or []
    tactics = {t["tactic"] for t in (summary.get("mitre_tactics") or [])}

    if hosts:
        out.append(f'Focus the most-affected host — try *"only critical on {hosts[0]["computer"]}"*.')
    if "Credential Access" in tactics:
        out.append('Credential-access activity detected — check authentications with *"show logon activity"*.')
    if {"Lateral Movement", "Command and Control"} & tactics:
        out.append('Movement/C2 signals present — ask *"what is the attack chain here?"* to sequence events.')
    rare = summary.get("rare_rules") or []
    if rare:
        out.append(f'{len(rare)} one-off detection(s) worth a look — ask *"explain {rare[0]}"*.')
    if not out:
        out.append('Ask *"what should I investigate first?"* for a prioritized triage.')
    return out[:4]


def _short_readout(summary: Optional[dict]) -> str:
    if not summary or not summary.get("total_events"):
        return ("**No detections fired at this severity** — that doesn't mean the host is clean. "
                "I can broaden the severity, or profile activity for you (logon summary / event stats). "
                'Try *"show everything"* or *"summarize logon activity"*.')
    parts = [f"**{summary['total_events']} detections.**"]
    lc = summary.get("level_counts") or {}
    if lc:
        parts.append("Severity — " + ", ".join(f"{k}: {v}" for k, v in lc.items()) + ".")
    tactics = summary.get("mitre_tactics") or []
    if tactics:
        parts.append("ATT&CK tactics: " + ", ".join(t["tactic"] for t in tactics[:5]) + ".")
    top = summary.get("top_rules") or []
    if top:
        parts.append("Top detections: " + "; ".join(f"{r['rule']} ({r['count']})" for r in top[:3]) + ".")
    hosts = summary.get("top_computers") or []
    if hosts:
        parts.append(f"Most-affected host: {hosts[0]['computer']} ({hosts[0]['count']}).")
    parts.append("\n\n**Suggested next steps:**\n" + "\n".join(f"- {p}" for p in _pivots(summary)))
    return " ".join(parts)


@app.post("/api/jobs/{job_id}/analyze", response_model=JobResponse)
async def analyze_job(job_id: str, body: AnalyzeRequest = AnalyzeRequest()):
    """
    Legacy one-shot scan endpoint (kept for compatibility; the chat endpoint is
    the primary interface). A prompt is routed through the LLM; otherwise uses
    supplied/default params.
    """
    _job_must_exist(job_id)

    if not storage.list_evtx_files(job_id):
        raise HTTPException(status_code=400, detail="No .evtx files found for this job.")

    if body.prompt:
        params = llm_agent.route(body.prompt, db.latest_scan(job_id)).params
    else:
        params = body.params or HayabusaParams()

    result = _execute_scan(job_id, params)["result"]

    if not result.success:
        return JobResponse(job_id=job_id, status=JobStatus.failed, error=result.error)

    return JobResponse(
        job_id=job_id,
        status=JobStatus.done,
        message="Scan complete.",
        download_url=f"/api/jobs/{job_id}/download",
        report_url=f"/api/jobs/{job_id}/report" if storage.csv_exists(job_id) else None,
    )


@app.post("/api/jobs/{job_id}/chat", response_model=ChatResponse)
async def chat(job_id: str, body: ChatRequest):
    """
    Primary conversational endpoint. Routes each message to scan / refine / ask,
    persists the turn, and returns the assistant's reply (+ artifacts on a scan).
    """
    _job_must_exist(job_id)
    message = body.message.strip()
    if not message:
        return ChatResponse(
            content="Please put your request down and try again.",
            intent=Intent.ask,
        )

    db.add_message(job_id, "user", message)
    last = db.latest_scan(job_id)
    routed = llm_agent.route(message, last)
    logger.info("Job %s routed intent=%s via=%s", job_id, routed.intent, routed.via)

    # Didn't understand the message — ask the analyst to rephrase (no scan).
    if routed.intent == Intent.unclear.value:
        nudge = ('I didn\'t quite catch that. Tell me what you\'d like to look for — e.g. '
                 '"show suspicious events", "search for mimikatz", or "why is this critical?"')
        db.add_message(job_id, "assistant", nudge, {"intent": "unclear"})
        return ChatResponse(content=nudge, intent=Intent.unclear)

    # Need more info before scanning (e.g. search with no keyword).
    if routed.clarification:
        db.add_message(job_id, "assistant", routed.clarification, {"intent": routed.intent})
        return ChatResponse(content=routed.clarification, intent=Intent(routed.intent))

    # Question about existing results — no scan.
    if routed.intent == "ask":
        summary = last.get("summary") if last else None
        history = db.get_messages(job_id)
        answer = llm_agent.answer_question(message, summary, history)
        db.add_message(job_id, "assistant", answer, {"intent": "ask"})
        return ChatResponse(content=answer, intent=Intent.ask)

    # scan or refine — run Hayabusa.
    params = routed.params
    ex = _execute_scan(job_id, params)
    result = ex["result"]

    if not result.success:
        content = f"The scan failed: {result.error}"
        db.add_message(job_id, "assistant", content, {"intent": routed.intent, "error": result.error})
        return ChatResponse(
            content=content, intent=Intent(routed.intent), error=result.error,
            command=params.command.value, resolved_params=params,
        )

    # No dead-ends: if a severity-filtered timeline found nothing, auto-broaden to
    # all levels so an unknown/quiet client's logs still yield a picture.
    prefix = ""
    empty = not ex["summary"] or ex["summary"].get("total_events", 0) == 0
    if (empty and params.command == HayabusaCommand.csv_timeline and params.min_level):
        broadened = params.model_copy(update={"min_level": None})
        ex2 = _execute_scan(job_id, broadened)
        if ex2["result"].success:
            params, ex = broadened, ex2
            prefix = f"No detections at **{routed.params.min_level}** severity, so I broadened to all levels.\n\n"

    content = prefix + f"Ran **{params.command.value}** ({_describe_params(params)}).\n\n{_short_readout(ex['summary'])}"
    has_report = storage.csv_exists(job_id)
    db.add_message(job_id, "assistant", content, {
        "intent": routed.intent, "scan_id": ex["scan_id"],
        "download": True, "report": has_report,
    })
    return ChatResponse(
        content=content,
        intent=Intent(routed.intent),
        command=params.command.value,
        resolved_params=params,
        download_url=f"/api/jobs/{job_id}/download",
        report_url=f"/api/jobs/{job_id}/report" if storage.csv_exists(job_id) else None,
        scan_id=ex["scan_id"],
    )


@app.get("/api/jobs")
async def list_sessions():
    """All chat sessions (for the sidebar), newest first."""
    return {"sessions": db.list_jobs()}


@app.get("/api/jobs/{job_id}/messages")
async def get_conversation(job_id: str):
    """Full conversation transcript for a job (replaces the logfile tail)."""
    _job_must_exist(job_id)
    return {"messages": db.get_messages(job_id)}


@app.get("/api/jobs/{job_id}", response_model=JobResponse)
async def get_job(job_id: str):
    """
    Poll job status.
    Phase 2: sync — will always be done or failed after analyze completes.
    Phase 5: async — may return 'running' while scan is in progress.
    """
    _job_must_exist(job_id)

    if storage.csv_exists(job_id):
        return JobResponse(
            job_id=job_id,
            status=JobStatus.done,
            download_url=f"/api/jobs/{job_id}/download",
        )

    return JobResponse(job_id=job_id, status=JobStatus.pending)


@app.get("/api/jobs/{job_id}/download")
async def download_csv(job_id: str):
    """Return the timeline CSV file."""
    _job_must_exist(job_id)

    if not storage.csv_exists(job_id):
        raise HTTPException(status_code=404, detail="CSV not ready. Run analyze first.")

    csv_bytes = storage.read_csv_bytes(job_id)

    return Response(
        content=csv_bytes,
        media_type="text/csv",
        headers={"Content-Disposition": f'attachment; filename="timeline-{job_id}.csv"'},
    )


class DirectoryRequest(BaseModel):
    directory_path: str


@app.post("/api/jobs/from-directory", response_model=JobResponse, status_code=status.HTTP_201_CREATED)
async def create_job_from_directory(body: DirectoryRequest):
    """
    Create a job by pointing at a server-side directory of .evtx files.
    Useful when files are already on the machine (e.g. Docker volume mount).
    """
    src = Path(body.directory_path).resolve()

    if not src.exists() or not src.is_dir():
        raise HTTPException(status_code=400, detail=f"Directory not found: {src}")

    evtx_files = list(src.rglob("*.evtx"))
    if not evtx_files:
        raise HTTPException(status_code=400, detail="No .evtx files found in that directory.")

    job_id = str(uuid.uuid4())
    storage.create_job_dirs(job_id)

    for evtx in evtx_files:
        safe_name = evtx.name
        storage.save_upload(job_id, safe_name, evtx.read_bytes())

    db.create_job(job_id, evtx_count=len(evtx_files))
    logger.info("Job %s created from directory %s with %d file(s)", job_id, src, len(evtx_files))

    return JobResponse(
        job_id=job_id,
        status=JobStatus.pending,
        message=f"{len(evtx_files)} file(s) loaded from {src}. POST /api/jobs/{job_id}/chat to start.",
    )


@app.get("/api/jobs/{job_id}/report")
async def download_report(job_id: str):
    """Generate and return the structured analysis report (built from the scan output)."""
    _job_must_exist(job_id)

    if not storage.csv_exists(job_id):
        raise HTTPException(
            status_code=404,
            detail="No analysis output is available yet. Run an analysis first.",
        )

    report_bytes = report_builder.build(job_id)

    return Response(
        content=report_bytes,
        media_type="text/html",
        headers={"Content-Disposition": f'inline; filename="report-{job_id[:8]}.html"'},
    )


@app.get("/api/logs")
async def get_logs(lines: int = 50):
    """Return the last N lines of the agent log (prompt → JSON history)."""
    if not LOG_FILE.exists():
        return {"logs": []}
    all_lines = LOG_FILE.read_text(encoding="utf-8").splitlines()
    return {"logs": all_lines[-lines:]}


@app.get("/health")
async def health():
    return {
        "status": "ok",
        "hayabusa_binary": str(config.HAYABUSA_BINARY),
        "binary_exists": config.HAYABUSA_BINARY.exists(),
        "rules_dir": str(config.RULES_DIR),
        "rules_exist": config.RULES_DIR.exists(),
    }
