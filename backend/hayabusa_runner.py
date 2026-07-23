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
import shutil
import subprocess
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

from backend import config, storage
from backend.models import HayabusaCommand, HayabusaParams

logger = logging.getLogger(__name__)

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


def _build_argv(job_id: str, params: HayabusaParams) -> list[str]:
    binary = str(config.HAYABUSA_BINARY)
    evtx_dir = str(storage.evtx_dir(job_id))
    out_csv = str(storage.output_csv(job_id))
    cmd = params.command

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
        if params.min_level and params.min_level.lower() in _VALID_LEVELS:
            argv += ["-m", params.min_level.lower()]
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
        # Writes two CSVs off a prefix; canonicalized afterward.
        prefix = str(storage.output_dir(job_id) / "logon-summary")
        argv = [
            binary, "logon-summary",
            "-d", evtx_dir,
            "-o", prefix,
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


def _canonicalize_output(job_id: str) -> Optional[Path]:
    """
    Ensure output/timeline.csv exists so the download endpoint + summarizer have
    one path regardless of subcommand. Commands that write with an -o prefix
    (logon-summary) leave their CSVs under a different name; copy the first here.
    """
    if storage.csv_exists(job_id):
        return storage.output_csv(job_id)

    produced = sorted(
        p for p in storage.output_dir(job_id).glob("*.csv")
        if p.name != storage.output_csv(job_id).name
    )
    if produced:
        shutil.copyfile(produced[0], storage.output_csv(job_id))
        return storage.output_csv(job_id)
    return None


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

    csv_path = _canonicalize_output(job_id)
    report_path = storage.output_report(job_id) if storage.report_exists(job_id) else None
    success = proc.returncode == 0 and csv_path is not None

    if not success:
        logger.warning(
            "Job %s scan failed (rc=%s): %s", job_id, proc.returncode,
            (proc.stderr or proc.stdout or "").strip()[:500],
        )

    return RunResult(
        success=success,
        stdout=proc.stdout,
        stderr=proc.stderr,
        csv_path=csv_path,
        report_path=report_path,
        argv=argv,
    )
