"""
Pulls CVE records from the NVD (National Vulnerability Database) API —
free, public, government data. Each record already has a description
and a CWE mapping, so this alone gives you thousands of labeled
examples with zero manual writing.

Run this on Kaggle (needs internet access enabled on the notebook):
    pip install requests
    python fetch_nvd.py --count 1000

NVD rate-limits unauthenticated requests to ~5 per 30 seconds, so this
script paces itself. For heavier use, get a free API key at
https://nvd.nist.gov/developers/request-an-api-key and pass it in.
"""

import argparse
import json
import time
from pathlib import Path

import requests

NVD_API = "https://services.nvd.nist.gov/rest/json/cves/2.0"
OUT_FILE = Path(__file__).parent / "raw_cve_data.jsonl"


def fetch_batch(start_index: int, results_per_page: int = 200, api_key: str | None = None) -> dict:
    headers = {"apiKey": api_key} if api_key else {}
    params = {"startIndex": start_index, "resultsPerPage": results_per_page}
    resp = requests.get(NVD_API, params=params, headers=headers, timeout=30)
    resp.raise_for_status()
    return resp.json()


def extract_record(cve_item: dict) -> dict | None:
    """Pulls the fields we actually need: CVE ID, description, CWE, severity."""
    cve = cve_item.get("cve", {})
    cve_id = cve.get("id")

    descriptions = cve.get("descriptions", [])
    description = next((d["value"] for d in descriptions if d["lang"] == "en"), None)
    if not description:
        return None

    # CWE mapping
    cwe_ids = []
    for weakness in cve.get("weaknesses", []):
        for desc in weakness.get("description", []):
            if desc["value"].startswith("CWE-"):
                cwe_ids.append(desc["value"])

    # Severity (prefer CVSS v3.1, fall back to v3.0 or v2)
    severity = None
    metrics = cve.get("metrics", {})
    for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        if key in metrics and metrics[key]:
            severity = metrics[key][0]["cvssData"].get("baseSeverity")
            if severity:
                break

    if not cwe_ids:
        return None  # skip records with no CWE mapping — that's our training signal

    return {
        "cve_id": cve_id,
        "description": description,
        "cwe_ids": cwe_ids,
        "severity": severity,
    }


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--count", type=int, default=1000, help="how many CVE records to fetch")
    parser.add_argument("--api-key", type=str, default=None, help="optional NVD API key")
    args = parser.parse_args()

    records = []
    start_index = 0
    page_size = 200

    while len(records) < args.count:
        print(f"Fetching records {start_index} to {start_index + page_size}...")
        data = fetch_batch(start_index, page_size, args.api_key)
        items = data.get("vulnerabilities", [])
        if not items:
            break

        for item in items:
            record = extract_record(item)
            if record:
                records.append(record)

        start_index += page_size
        time.sleep(6 if not args.api_key else 0.6)  # respect rate limits

    records = records[:args.count]
    with open(OUT_FILE, "w") as f:
        for r in records:
            f.write(json.dumps(r) + "\n")

    print(f"Saved {len(records)} CVE records with CWE mappings to {OUT_FILE}")


if __name__ == "__main__":
    main()
