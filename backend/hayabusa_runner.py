"""
Builds and executes the Hayabusa CLI for each supported command.

CLI flag reference (source of truth): src/detections/configs.rs.
Every invocation is NON-INTERACTIVE:
  -w / --no-wizard   skips the csv-timeline scan wizard AND is *required* by
                     -m/--min-level and -r/--rules (clap `requires = "no_wizard"`).
  -q / --quiet       suppress the startup banner        (global)
  -K / --no-color    no ANSI color in output            (global)
  -C / --clobber     overwrite an existing output file
  -Q / --quiet-errors  don't write a stray error-log file (detection cmds only)

The primary CSV is always canonicalized to storage.output_csv(job_id)
(`timeline.csv`) so downstream (download endpoint, summarizer) has one path.
"""
from __future__ import annotations

import logging
import re
import shutil
import subprocess
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

from backend import config, storage
from backend.models import HayabusaCommand, HayabusaParams

logger = logging.getLogger(__name__)

_ANSI_RE = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")


def _strip_ansi(text: Optional[str]) -> str:
    return _ANSI_RE.sub("", text or "").strip()

# Applied to every subcommand.
_BASE = ["-q", "-K", "-C"]
# Extra flag valid on detection subcommands (not `search`).
_QUIET_ERRORS = ["-Q"]

_VALID_LEVELS = {"informational", "low", "medium", "high", "critical"}


@dataclass
class RunResult:
    success: bool
    stdout: str
    stderr: str
    csv_path: Optional[Path] = None
    report_path: Optional[Path] = None
    argv: list[str] = field(default_factory=list)

    @property
    def error(self) -> str:
        """Best-effort human-readable failure reason."""
        return (self.stderr or self.stdout or "Hayabusa returned a non-zero exit code.").strip()


def _fmt_date(value: str, *, end: bool = False) -> str:
    """
    Hayabusa expects a full timestamp with offset (e.g. "2020-02-22 00:00:00 +00:00").
    Expand a bare YYYY-MM-DD; pass anything already fuller through untouched.
    """
    value = value.strip()
    if len(value) == 10 and value[4] == "-" and value[7] == "-":
        return f"{value} {'23:59:59' if end else '00:00:00'} +00:00"
    return value


def _rules_config() -> str:
    """The `-c/--rules-config` dir (Hayabusa default is ./rules/config)."""
    return str(Path(config.RULES_DIR) / "config")


def _output_for(job_id: str, command: HayabusaCommand) -> Path:
    """Per-command output path so commands never overwrite each other's CSV.
    csv-timeline keeps the canonical timeline.csv (used by the report + Q&A retrieval)."""
    d = storage.output_dir(job_id)
    if command == HayabusaCommand.search:
        return d / "search.csv"
    if command == HayabusaCommand.eid_metrics:
        return d / "eid-metrics.csv"
    if command == HayabusaCommand.logon_summary:
        return d / "logon-summary"  # prefix; Hayabusa appends suffixes
    return storage.output_csv(job_id)  # csv-timeline -> timeline.csv


def _build_argv(job_id: str, params: HayabusaParams) -> list[str]:
    binary = str(config.HAYABUSA_BINARY)
    evtx_dir = str(storage.evtx_dir(job_id))
    cmd = params.command
    out_csv = str(_output_for(job_id, cmd))

    if cmd == HayabusaCommand.csv_timeline:
        argv = [
            binary, "csv-timeline",
            "-d", evtx_dir,
            "-o", out_csv,
            "-H", str(storage.output_report(job_id)),
            "-r", str(config.RULES_DIR),
            "-c", _rules_config(),
            # 'verbose' profile adds MitreTactics/MitreTags columns so the
            # summarizer can report the ATT&CK "shape" of the activity.
            "-p", "verbose",
            "-w", *_BASE, *_QUIET_ERRORS,
        ]
        # NOTE: csv-timeline always captures the FULL timeline (no -m/min-level).
        # Severity is applied as a Python "view" over this complete set, so detail
        # and count questions (e.g. "details of event id 3") always see every row.
        if params.timeline_start:
            argv += ["--timeline-start", _fmt_date(params.timeline_start)]
        if params.timeline_end:
            argv += ["--timeline-end", _fmt_date(params.timeline_end, end=True)]
        if params.include_computer:
            argv += ["--include-computer", params.include_computer]
        return argv

    if cmd == HayabusaCommand.search:
        # `search` has NO --rules flag (its -r means --regex); it only reads
        # -c/--rules-config. Case-insensitive keyword match.
        return [
            binary, "search",
            "-d", evtx_dir,
            "-o", out_csv,
            "-c", _rules_config(),
            "-i",
            "-k", (params.keyword or "").strip(),
            *_BASE,
        ]

    if cmd == HayabusaCommand.logon_summary:
        # Writes two CSVs off the prefix (out_csv = ".../logon-summary").
        argv = [
            binary, "logon-summary",
            "-d", evtx_dir,
            "-o", out_csv,
            "-c", _rules_config(),
            *_BASE, *_QUIET_ERRORS,
        ]
        if params.timeline_start:
            argv += ["--timeline-start", _fmt_date(params.timeline_start)]
        if params.timeline_end:
            argv += ["--timeline-end", _fmt_date(params.timeline_end, end=True)]
        return argv

    if cmd == HayabusaCommand.eid_metrics:
        return [
            binary, "eid-metrics",
            "-d", evtx_dir,
            "-o", out_csv,
            "-c", _rules_config(),
            *_BASE, *_QUIET_ERRORS,
        ]

    raise ValueError(f"Unsupported command: {cmd}")


def _resolve_output(job_id: str, command: HayabusaCommand) -> Optional[Path]:
    """Return the CSV this command actually produced (its own file, not a shared one)."""
    if command == HayabusaCommand.logon_summary:
        produced = sorted(storage.output_dir(job_id).glob("logon-summary*.csv"))
        return produced[0] if produced else None
    primary = _output_for(job_id, command)
    return primary if primary.exists() else None


def run(job_id: str, params: HayabusaParams) -> RunResult:
    """Execute Hayabusa for `params` against the job's uploaded .evtx files."""
    argv = _build_argv(job_id, params)
    logger.info("Job %s running: %s", job_id, " ".join(argv))

    try:
        proc = subprocess.run(
            argv,
            capture_output=True,
            text=True,
            timeout=config.SCAN_TIMEOUT_SECONDS,
            cwd=str(config.BASE_DIR),  # resolve any relative defaults against repo root
        )
    except subprocess.TimeoutExpired:
        return RunResult(
            False, "", f"Scan timed out after {config.SCAN_TIMEOUT_SECONDS}s.", argv=argv
        )
    except FileNotFoundError:
        return RunResult(
            False, "", f"Hayabusa binary not found at {config.HAYABUSA_BINARY}.", argv=argv
        )

    csv_path = _resolve_output(job_id, params.command)
    report_path = storage.output_report(job_id) if storage.report_exists(job_id) else None
    # A clean exit with no output is an EMPTY result (e.g. no logon events), not a failure.
    success = proc.returncode == 0

    if not success:
        logger.warning(
            "Job %s scan failed (rc=%s): %s", job_id, proc.returncode,
            _strip_ansi(proc.stderr or proc.stdout)[:500],
        )

    return RunResult(
        success=success,
        stdout=_strip_ansi(proc.stdout),
        stderr=_strip_ansi(proc.stderr),
        csv_path=csv_path,
        report_path=report_path,
        argv=argv,
    )
