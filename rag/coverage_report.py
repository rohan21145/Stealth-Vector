"""
Coverage report schema for the purple-team loop.

Three buckets, not two — "not yet tested" is tracked explicitly rather
than silently absent, so the report is honest about what it actually
verified vs. what's simply outside current tool coverage.
"""

from dataclasses import dataclass, field
from enum import Enum
import json
import time


class CoverageStatus(str, Enum):
    DETECTED = "detected"        # action ran, matching SIEM alert found
    GAP = "gap"                  # action ran, no matching alert — real gap
    UNTESTED = "untested"        # technique not yet covered by any tool wrapper


@dataclass
class TechniqueResult:
    technique_id: str            # MITRE ATT&CK ID, e.g. "T1110" (brute force)
    technique_name: str
    status: CoverageStatus
    tool_used: str = ""          # which wrapper ran this, empty if untested
    notes: str = ""              # e.g. "Sigma rule drafted, pending review"
    timestamp: str = field(default_factory=lambda: time.strftime("%Y-%m-%dT%H:%M:%S%z"))


@dataclass
class CoverageReport:
    target: str
    results: list[TechniqueResult] = field(default_factory=list)

    def add(self, result: TechniqueResult):
        self.results.append(result)

    def summary(self) -> dict:
        total = len(self.results)
        counts = {status.value: 0 for status in CoverageStatus}
        for r in self.results:
            counts[r.status.value] += 1
        return {
            "target": self.target,
            "total_techniques_considered": total,
            "detected": counts[CoverageStatus.DETECTED.value],
            "gaps": counts[CoverageStatus.GAP.value],
            "untested": counts[CoverageStatus.UNTESTED.value],
            "coverage_pct_of_tested": (
                round(100 * counts[CoverageStatus.DETECTED.value] /
                      max(1, counts[CoverageStatus.DETECTED.value] + counts[CoverageStatus.GAP.value]), 1)
            ),
        }

    def to_json(self) -> str:
        return json.dumps(
            {
                "summary": self.summary(),
                "results": [
                    {
                        "technique_id": r.technique_id,
                        "technique_name": r.technique_name,
                        "status": r.status.value,
                        "tool_used": r.tool_used,
                        "notes": r.notes,
                        "timestamp": r.timestamp,
                    }
                    for r in self.results
                ],
            },
            indent=2,
        )


# Example usage
if __name__ == "__main__":
    report = CoverageReport(target="lab-webapp-01")

    report.add(TechniqueResult(
        technique_id="T1110", technique_name="Brute Force",
        status=CoverageStatus.DETECTED, tool_used="ffuf + Wazuh",
    ))
    report.add(TechniqueResult(
        technique_id="T1190", technique_name="Exploit Public-Facing Application",
        status=CoverageStatus.GAP, tool_used="nuclei",
        notes="No alert fired — Sigma rule drafted, pending human review",
    ))
    report.add(TechniqueResult(
        technique_id="T1557", technique_name="Adversary-in-the-Middle",
        status=CoverageStatus.UNTESTED,
        notes="No tool wrapper built for this technique yet",
    ))

    print(report.to_json())
