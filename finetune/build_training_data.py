"""
Converts raw_cve_data.jsonl (from fetch_nvd.py) into instruction-tuning
pairs: {"instruction": ..., "output": ...} in your report format.

This is the "classification + report formatting" task we scoped
earlier — given a vulnerability description, output severity, CWE,
and a structured note. Narrow, legitimate, and exactly what
Foundation-Sec-8B-Reasoning (or a QLoRA fine-tune on top of it) is
good at.

Run:
    python build_training_data.py
"""

import json
from pathlib import Path

IN_FILE = Path(__file__).parent / "raw_cve_data.jsonl"
OUT_FILE = Path(__file__).parent / "training_data.jsonl"

SEVERITY_FALLBACK = "Not rated"


def build_pair(record: dict) -> dict:
    cwe_str = ", ".join(record["cwe_ids"])
    severity = record["severity"] or SEVERITY_FALLBACK

    instruction = (
        f"Classify the following vulnerability description. Identify the "
        f"CWE category and severity, and write a one-line remediation note.\n\n"
        f"Description: {record['description']}"
    )

    output = (
        f"CWE: {cwe_str}\n"
        f"Severity: {severity}\n"
        f"Remediation: Review input validation and access control relevant to "
        f"the weakness class above; consult the CWE entry for mitigation patterns."
    )

    return {"instruction": instruction, "output": output, "source_cve": record["cve_id"]}


def main():
    if not IN_FILE.exists():
        print(f"{IN_FILE} not found — run fetch_nvd.py first.")
        return

    pairs = []
    with open(IN_FILE) as f:
        for line in f:
            record = json.loads(line)
            pairs.append(build_pair(record))

    with open(OUT_FILE, "w") as f:
        for p in pairs:
            f.write(json.dumps(p) + "\n")

    print(f"Wrote {len(pairs)} training pairs to {OUT_FILE}")
    print("\nExample:")
    print(json.dumps(pairs[0], indent=2))


if __name__ == "__main__":
    main()
