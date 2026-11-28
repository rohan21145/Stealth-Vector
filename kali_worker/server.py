"""
Kali tool-execution worker.

Run this ON your Kali machine. Your agent (running wherever the LLM
planner lives) calls these HTTP endpoints instead of SSH-ing in and
running raw commands. The LLM never sees or writes shell strings —
it calls a function with structured arguments, and this server is
the only thing that actually touches subprocess.

Start it with:
    uvicorn server:app --host 0.0.0.0 --port 8787

Then lock down access to port 8787 at the network level (firewall rule,
VPN, or at minimum an API key — see API_KEY below) since this server
can execute commands on your machine.
"""

import subprocess
import os
from fastapi import FastAPI, HTTPException, Header
from pydantic import BaseModel

from scope import require_in_scope
from audit import log_call

app = FastAPI(title="Kali Tool Worker")

# Minimal auth — set a real secret via environment variable before exposing
# this beyond localhost. Without this, anyone who can reach the port can
# run tools against anything in your scope.yaml.
API_KEY = os.environ.get("WORKER_API_KEY", "changeme-set-a-real-key")


def check_auth(x_api_key: str | None):
    if x_api_key != API_KEY:
        raise HTTPException(status_code=401, detail="Invalid or missing API key")


# ---------- Recon tools: read-only, run automatically ----------

class NmapRequest(BaseModel):
    target: str
    ports: str = "1-1000"


@app.post("/scan/nmap")
def run_nmap(req: NmapRequest, x_api_key: str = Header(None)):
    check_auth(x_api_key)
    require_in_scope(req.target)
    log_call("nmap", req.dict(), "started")
    try:
        result = subprocess.run(
            ["nmap", "-sV", "-p", req.ports, req.target],
            capture_output=True, text=True, timeout=180,
        )
        log_call("nmap", req.dict(), "completed", result.stdout)
        return {"stdout": result.stdout, "stderr": result.stderr, "returncode": result.returncode}
    except subprocess.TimeoutExpired:
        log_call("nmap", req.dict(), "error", "timeout")
        raise HTTPException(status_code=408, detail="nmap timed out")


class HttpxRequest(BaseModel):
    target: str


@app.post("/scan/httpx")
def run_httpx(req: HttpxRequest, x_api_key: str = Header(None)):
    check_auth(x_api_key)
    require_in_scope(req.target)
    log_call("httpx", req.dict(), "started")
    try:
        result = subprocess.run(
            ["httpx", "-u", req.target, "-title", "-status-code", "-tech-detect", "-silent"],
            capture_output=True, text=True, timeout=60,
        )
        log_call("httpx", req.dict(), "completed", result.stdout)
        return {"stdout": result.stdout, "stderr": result.stderr, "returncode": result.returncode}
    except subprocess.TimeoutExpired:
        log_call("httpx", req.dict(), "error", "timeout")
        raise HTTPException(status_code=408, detail="httpx timed out")


class SubfinderRequest(BaseModel):
    domain: str


@app.post("/scan/subfinder")
def run_subfinder(req: SubfinderRequest, x_api_key: str = Header(None)):
    check_auth(x_api_key)
    require_in_scope(req.domain)
    log_call("subfinder", req.dict(), "started")
    try:
        result = subprocess.run(
            ["subfinder", "-d", req.domain, "-silent"],
            capture_output=True, text=True, timeout=120,
        )
        log_call("subfinder", req.dict(), "completed", result.stdout)
        return {"stdout": result.stdout, "stderr": result.stderr, "returncode": result.returncode}
    except subprocess.TimeoutExpired:
        log_call("subfinder", req.dict(), "error", "timeout")
        raise HTTPException(status_code=408, detail="subfinder timed out")


# ---------- Detection tool: templates can be noisy, still read-mostly ----------

class NucleiRequest(BaseModel):
    target: str
    severity: str = "low,medium,high,critical"


@app.post("/scan/nuclei")
def run_nuclei(req: NucleiRequest, x_api_key: str = Header(None)):
    check_auth(x_api_key)
    require_in_scope(req.target)
    log_call("nuclei", req.dict(), "started")
    try:
        result = subprocess.run(
            ["nuclei", "-u", req.target, "-severity", req.severity, "-silent"],
            capture_output=True, text=True, timeout=300,
        )
        log_call("nuclei", req.dict(), "completed", result.stdout)
        return {"stdout": result.stdout, "stderr": result.stderr, "returncode": result.returncode}
    except subprocess.TimeoutExpired:
        log_call("nuclei", req.dict(), "error", "timeout")
        raise HTTPException(status_code=408, detail="nuclei timed out")


# ---------- Intrusive tools: require explicit human approval flag ----------

class FfufRequest(BaseModel):
    target_url: str  # must contain FUZZ placeholder, e.g. http://host/FUZZ
    wordlist: str  # path to an existing wordlist on the Kali box
    approved_by_human: bool = False  # operator must review and set this True


@app.post("/scan/ffuf")
def run_ffuf(req: FfufRequest, x_api_key: str = Header(None)):
    check_auth(x_api_key)
    # extract host for scope check
    from urllib.parse import urlparse
    host = urlparse(req.target_url.replace("FUZZ", "")).hostname or ""
    require_in_scope(host)

    if not req.approved_by_human:
        log_call("ffuf", req.dict(), "blocked", "awaiting human approval")
        raise HTTPException(
            status_code=403,
            detail="ffuf is an active/intrusive scan — set approved_by_human=true "
                    "after a human reviews this request.",
        )

    log_call("ffuf", req.dict(), "started")
    try:
        result = subprocess.run(
            ["ffuf", "-u", req.target_url, "-w", req.wordlist, "-silent"],
            capture_output=True, text=True, timeout=300,
        )
        log_call("ffuf", req.dict(), "completed", result.stdout)
        return {"stdout": result.stdout, "stderr": result.stderr, "returncode": result.returncode}
    except subprocess.TimeoutExpired:
        log_call("ffuf", req.dict(), "error", "timeout")
        raise HTTPException(status_code=408, detail="ffuf timed out")


@app.get("/health")
def health():
    return {"status": "ok"}
