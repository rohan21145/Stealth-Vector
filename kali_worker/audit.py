"""
Append-only audit log. Every tool invocation is recorded here before
and after execution — this is both a safety control and the evidence
trail you'll want for your project write-up / resume demo.
"""

import json
import time
from pathlib import Path

LOG_FILE = Path(__file__).parent / "audit.log"


def log_call(tool: str, args: dict, status: str, result_summary: str = ""):
    entry = {
        "timestamp": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        "tool": tool,
        "args": args,
        "status": status,  # "started" | "completed" | "blocked" | "error"
        "result_summary": result_summary[:2000],  # cap to keep log readable
    }
    with open(LOG_FILE, "a") as f:
        f.write(json.dumps(entry) + "\n")
