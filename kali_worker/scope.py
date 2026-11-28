"""
Scope enforcement for the Kali tool-execution worker.

Every single tool call MUST pass through is_in_scope() before anything
touches subprocess. No exceptions, no "just this once" bypass flags.

Edit scope.yaml to add/remove authorized targets. Never hardcode targets
in code — keep them in the config file so you can audit what's allowed
at a glance, and so a target can't accidentally end up in scope just
because it appeared in a function call somewhere.
"""

import ipaddress
import yaml
from pathlib import Path

SCOPE_FILE = Path(__file__).parent / "scope.yaml"


def load_scope() -> dict:
    if not SCOPE_FILE.exists():
        return {"hosts": [], "cidrs": [], "domains": []}
    with open(SCOPE_FILE) as f:
        return yaml.safe_load(f) or {"hosts": [], "cidrs": [], "domains": []}


def is_in_scope(target: str) -> bool:
    """
    Returns True only if target is explicitly authorized.
    Checks exact host match, CIDR membership, and domain suffix match.
    """
    scope = load_scope()

    # Exact host match (IP or hostname)
    if target in scope.get("hosts", []):
        return True

    # CIDR range match (for IP targets)
    try:
        target_ip = ipaddress.ip_address(target)
        for cidr in scope.get("cidrs", []):
            if target_ip in ipaddress.ip_network(cidr):
                return True
    except ValueError:
        pass  # target isn't a bare IP, skip CIDR check

    # Domain suffix match (e.g. "lab.local" covers "app.lab.local")
    for domain in scope.get("domains", []):
        if target == domain or target.endswith("." + domain):
            return True

    return False


def require_in_scope(target: str):
    """Raises if target is not authorized. Use this at the top of every tool wrapper."""
    if not is_in_scope(target):
        raise PermissionError(
            f"'{target}' is not in scope.yaml — refusing to run any tool against it. "
            f"Add it to scope.yaml explicitly if this is an authorized target."
        )
