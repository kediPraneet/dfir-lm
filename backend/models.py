from __future__ import annotations
from enum import Enum
from typing import Optional
from pydantic import BaseModel, Field


class JobStatus(str, Enum):
    pending = "pending"
    running = "running"
    done = "done"
    failed = "failed"


class HayabusaCommand(str, Enum):
    csv_timeline = "csv-timeline"
    search = "search"
    logon_summary = "logon-summary"
    eid_metrics = "eid-metrics"


class HayabusaParams(BaseModel):
    """
    Structured parameters passed to the Hayabusa runner.
    Phase 2: populated with defaults.
    Phase 4: LLM fills these from the user prompt.
    """
    command: HayabusaCommand = HayabusaCommand.csv_timeline
    min_level: Optional[str] = Field(None, description="informational | low | medium | high | critical")
    timeline_start: Optional[str] = Field(None, description="YYYY-MM-DD")
    timeline_end: Optional[str] = Field(None, description="YYYY-MM-DD")
    keyword: Optional[str] = Field(None, description="Keyword for search command")
    include_computer: Optional[str] = Field(None, description="Filter by computer name")


class AnalyzeRequest(BaseModel):
    prompt: Optional[str] = Field(None, description="Plain-English prompt (Phase 4). Omit for default full scan.")
    params: Optional[HayabusaParams] = None


class JobResponse(BaseModel):
    job_id: str
    status: JobStatus
    message: Optional[str] = None
    download_url: Optional[str] = None
    report_url: Optional[str] = None
    error: Optional[str] = None


class Intent(str, Enum):
    scan = "scan"
    refine = "refine"
    ask = "ask"
    unclear = "unclear"


class ChatRequest(BaseModel):
    message: str = Field(..., description="The analyst's chat message.")


class ChatResponse(BaseModel):
    """One assistant turn in a job's conversation."""
    role: str = "assistant"
    content: str
    intent: Intent
    # Populated when the turn ran a scan.
    command: Optional[str] = None
    resolved_params: Optional[HayabusaParams] = None
    download_url: Optional[str] = None
    download_full_url: Optional[str] = None
    report_url: Optional[str] = None
    report_full_url: Optional[str] = None
    scan_id: Optional[int] = None
    error: Optional[str] = None


class Message(BaseModel):
    role: str
    content: str
    created_at: Optional[str] = None
