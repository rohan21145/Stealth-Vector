"""
Tool functions for your agent's LLM planner (LangGraph, plain function-calling
loop, whatever you use). These wrap HTTP calls to the Kali worker — the LLM
calls these Python functions with structured arguments; it never sees or
writes a raw shell command.

Example use with any LLM tool-calling API:
    tools = [run_nmap_scan, run_httpx_probe, run_nuclei_scan, request_ffuf_fuzz]
    # pass these to your model's function-calling interface
"""

import requests

WORKER_URL = "http://192.168.56.1:8787"  # your Kali box's address on the lab network
API_KEY = "changeme-set-a-real-key"       # must match WORKER_API_KEY on the server

HEADERS = {"x-api-key": API_KEY}


def run_nmap_scan(target: str, ports: str = "1-1000") -> dict:
    """Run an nmap service/version scan against an in-scope target."""
    r = requests.post(f"{WORKER_URL}/scan/nmap", json={"target": target, "ports": ports}, headers=HEADERS)
    return r.json()


def run_httpx_probe(target: str) -> dict:
    """Probe a target URL/host for HTTP status, title, and tech stack."""
    r = requests.post(f"{WORKER_URL}/scan/httpx", json={"target": target}, headers=HEADERS)
    return r.json()


def run_subfinder_enum(domain: str) -> dict:
    """Enumerate subdomains for an in-scope domain."""
    r = requests.post(f"{WORKER_URL}/scan/subfinder", json={"domain": domain}, headers=HEADERS)
    return r.json()


def run_nuclei_scan(target: str, severity: str = "low,medium,high,critical") -> dict:
    """Run nuclei template-based vulnerability detection against an in-scope target."""
    r = requests.post(f"{WORKER_URL}/scan/nuclei", json={"target": target, "severity": severity}, headers=HEADERS)
    return r.json()


def request_ffuf_fuzz(target_url: str, wordlist: str) -> dict:
    """
    Request a directory/parameter fuzzing scan. This is intrusive and will be
    BLOCKED until a human sets approved_by_human=True on the server side —
    the agent cannot self-approve this.
    """
    r = requests.post(
        f"{WORKER_URL}/scan/ffuf",
        json={"target_url": target_url, "wordlist": wordlist, "approved_by_human": False},
        headers=HEADERS,
    )
    return r.json()
