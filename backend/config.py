import os
from pathlib import Path

BASE_DIR = Path(__file__).parent.parent

HAYABUSA_BINARY = Path(
    os.environ.get("HAYABUSA_BINARY", str(Path.home() / "hayabusa-engine" / "hayabusa"))
)

RULES_DIR = Path(
    os.environ.get("RULES_DIR", str(BASE_DIR / "rules"))
)

JOBS_DIR = Path(
    os.environ.get("JOBS_DIR", str(BASE_DIR / "jobs"))
)

# Maximum upload size per file (100 MB)
MAX_UPLOAD_BYTES = int(os.environ.get("MAX_UPLOAD_BYTES", 100 * 1024 * 1024))

# Hayabusa scan timeout in seconds (30 minutes)
SCAN_TIMEOUT_SECONDS = int(os.environ.get("SCAN_TIMEOUT_SECONDS", 1800))

# CORS — comma-separated list of allowed origins
CORS_ORIGINS = os.environ.get("CORS_ORIGINS", "http://localhost:3000,http://localhost:5173").split(",")

# SQLite conversation memory. Lives under JOBS_DIR (gitignored, survives restarts).
DB_PATH = Path(os.environ.get("DB_PATH", str(JOBS_DIR / "agent.db")))
