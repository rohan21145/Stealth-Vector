# Kali Tool Worker

A small API that lets your AI agent run recon/scan tools on your Kali
machine safely, instead of giving it raw shell access.

## How it works

```
LLM planner  -->  agent_tools.py (Python functions)  -->  HTTP  -->  server.py (on Kali)  -->  subprocess
```

The LLM never writes or sees a shell command. It calls a typed function
(`run_nmap_scan(target="10.0.0.5")`), which becomes an HTTP request, which
the worker validates against `scope.yaml` before touching `subprocess` at all.

## Setup (on your Kali machine)

```bash
pip install fastapi uvicorn pydantic pyyaml requests

# Set a real API key, don't leave the default
export WORKER_API_KEY="pick-a-long-random-string"

# Edit scope.yaml with your actual authorized lab targets

uvicorn server:app --host 0.0.0.0 --port 8787
```

## Setup (wherever your agent/LLM planner runs)

Edit `agent_tools.py`:
- `WORKER_URL` → your Kali box's IP on the lab network
- `API_KEY` → must match `WORKER_API_KEY` from the server

Then register the functions in `agent_tools.py` as tools with your LLM's
function-calling interface.

## Security checklist before you run this against anything

- [ ] **Network isolation**: Kali box and lab targets on an isolated
      VLAN/network, not your home network or the open internet.
- [ ] **Real API key set**: never leave `WORKER_API_KEY` as the default.
- [ ] **Firewall the port**: 8787 should only be reachable from wherever
      your agent runs, not the whole network.
- [ ] **scope.yaml reviewed**: only targets you own or have written
      authorization to test. This is the single most important control —
      it's checked on every single tool call, with no bypass path.
- [ ] **ffuf (and any other intrusive tool you add) stays gated**: the
      agent cannot self-approve `approved_by_human`. Only flip it after
      you've personally reviewed the request.
- [ ] **Read `audit.log` regularly** — it's a flat JSON-lines file, one
      entry per tool call, with timestamps. This is also your evidence
      trail for a project write-up.

## Extending this

To add a new tool (e.g. a ZAP API wrapper):
1. Write a new endpoint in `server.py` following the existing pattern:
   check auth → `require_in_scope()` → `log_call()` → `subprocess.run()`
   with a timeout → log the result.
2. Decide if it's recon (auto-run) or intrusive (needs
   `approved_by_human`, like `ffuf`).
3. Add a matching function in `agent_tools.py` for your planner to call.

## What this deliberately does NOT do

- It does not give the LLM a generic "run shell command" tool. Every
  capability is an explicit, reviewed function — this is the whole point.
- It does not auto-approve active/intrusive scans. A human stays in the
  loop for anything beyond passive recon and detection.
- It does not generate or run exploit code. It wraps existing, standard
  recon/scanning tools only.
