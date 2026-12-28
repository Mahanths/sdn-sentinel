"""Data schemas, owner SI band definitions, and JSON/Markdown report writers."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from enum import Enum
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
import json


class AcceptanceLevel(str, Enum):
    SOURCE_VERIFIED = "SOURCE VERIFIED"
    OFFLINE_TEST_VERIFIED = "OFFLINE TEST VERIFIED"
    SINGLE_NODE_LIVE_TEST_VERIFIED = "SINGLE-NODE LIVE TEST VERIFIED"
    THREE_NODE_LIVE_TEST_VERIFIED = "THREE-NODE LIVE TEST VERIFIED"
    DEPLOYMENT_VERIFIED = "DEPLOYMENT VERIFIED"


class TestStatus(str, Enum):
    __test__ = False
    PASS = "PASS"
    FAIL = "FAIL"
    BLOCKED = "BLOCKED"


# Owner-approved decimal SI policy bands: (trust_min, trust_max, action, rate_kbps, action_profile)
OWNER_POLICY_BANDS: Tuple[Tuple[int, int, str, int, str], ...] = (
    (80, 100, "ALLOW", 0, "ALLOW_NORMAL"),
    (70, 79, "RATE_LIMIT", 5000, "RATE_LIMIT_HIGH"),
    (60, 69, "RATE_LIMIT", 1000, "RATE_LIMIT_MEDIUM"),
    (50, 59, "RATE_LIMIT", 512, "RATE_LIMIT_LOW"),
    (30, 49, "ISOLATE", 0, "QUARANTINE"),
    (0, 29, "BLOCK", 0, "HARD_BLOCK"),
)

# Synthetic ephemeral hosts strictly isolated from protected DB rows (24149 gateway, 24181, 24182)
SYNTHETIC_TEST_HOSTS: Tuple[Dict[str, str], ...] = (
    {"name": "h1", "mac": "02:aa:00:00:01:01", "ip": "10.0.0.101", "vlan": "None"},
    {"name": "h2", "mac": "02:aa:00:00:01:02", "ip": "10.0.0.102", "vlan": "None"},
    {"name": "h3", "mac": "02:aa:00:00:01:03", "ip": "10.0.0.103", "vlan": "None"},
)


def expected_band_for_trust(trust_score: float) -> Tuple[str, int, str]:
    """Resolve owner-approved (action, decimal_si_rate_kbps, action_profile) for a numeric trust score."""
    if trust_score < 0.0 or trust_score > 100.0:
        raise ValueError(f"Trust score out of range [0, 100]: {trust_score}")
    rounded_int = int(trust_score)
    for low, high, action, rate_kbps, profile in OWNER_POLICY_BANDS:
        if low <= rounded_int <= high:
            return action, rate_kbps, profile
    raise ValueError(f"No policy band mapped for trust score: {trust_score}")


@dataclass
class TestCaseResult:
    __test__ = False
    test_id: str
    module: str
    stage: str
    preconditions: List[str]
    input_data: Dict[str, Any]
    expected_result: str
    actual_result: str
    evidence_location: str
    status: str
    duration_ms: float = 0.0
    notes: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "test_id": self.test_id,
            "module": self.module,
            "stage": self.stage,
            "preconditions": list(self.preconditions),
            "input": self.input_data,
            "expected_result": self.expected_result,
            "actual_result": self.actual_result,
            "evidence_location": self.evidence_location,
            "status": self.status,
            "duration_ms": round(self.duration_ms, 2),
            "notes": self.notes,
        }


@dataclass
class RunManifest:
    run_id: str
    mode: str
    target_topology: str
    gate_authorized: int
    acceptance_levels_verified: List[str]
    started_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    completed_at: Optional[str] = None
    environment_metadata: Dict[str, Any] = field(default_factory=dict)
    preservation_before: Dict[str, Any] = field(default_factory=dict)
    preservation_after: Dict[str, Any] = field(default_factory=dict)
    tests: List[TestCaseResult] = field(default_factory=list)
    failure_summaries: List[str] = field(default_factory=list)

    def summary_counts(self) -> Dict[str, int]:
        passed = sum(1 for t in self.tests if t.status == TestStatus.PASS.value)
        failed = sum(1 for t in self.tests if t.status == TestStatus.FAIL.value)
        blocked = sum(1 for t in self.tests if t.status == TestStatus.BLOCKED.value)
        return {"total": len(self.tests), "passed": passed, "failed": failed, "blocked": blocked}

    def to_dict(self) -> Dict[str, Any]:
        counts = self.summary_counts()
        overall_pass = counts["failed"] == 0 and counts["blocked"] == 0 and counts["total"] > 0
        return {
            "run_id": self.run_id,
            "mode": self.mode,
            "target_topology": self.target_topology,
            "gate_authorized": self.gate_authorized,
            "overall_status": "PASS" if overall_pass else ("BLOCKED" if counts["failed"] == 0 and counts["blocked"] > 0 else "FAIL"),
            "acceptance_levels_verified": list(self.acceptance_levels_verified),
            "started_at": self.started_at,
            "completed_at": self.completed_at or datetime.now(timezone.utc).isoformat(),
            "environment_metadata": self.environment_metadata,
            "preservation_before": self.preservation_before,
            "preservation_after": self.preservation_after,
            "summary": counts,
            "failure_summaries": list(self.failure_summaries),
            "tests": [t.to_dict() for t in self.tests],
        }


def write_run_artifacts(manifest: RunManifest, evidence_dir: Path) -> Tuple[Path, Path]:
    """Persist structured results.json and human-readable report.md into evidence_dir."""
    evidence_dir.mkdir(parents=True, exist_ok=True)
    payload = manifest.to_dict()
    json_path = evidence_dir / "results.json"
    md_path = evidence_dir / "report.md"

    json_path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")

    s = payload["summary"]
    lines = [
        f"# SDN Sentinel V3 Live Integration Report (`{manifest.run_id}`)",
        "",
        f"- **Mode:** `{manifest.mode}`",
        f"- **Topology:** `{manifest.target_topology}`",
        f"- **Gate Authorized:** `Gate {manifest.gate_authorized}`",
        f"- **Overall Status:** **{payload['overall_status']}** (`{s['passed']}` passed, `{s['failed']}` failed, `{s['blocked']}` blocked / `{s['total']}` total)",
        f"- **Acceptance Levels Claimed:** `{', '.join(manifest.acceptance_levels_verified) or 'NONE'}`",
        "",
        "## Test Matrix Results",
        "",
        "| Test ID | Module | Stage | Status | Expected | Actual | Evidence |",
        "| --- | --- | --- | --- | --- | --- | --- |",
    ]
    for tc in manifest.tests:
        lines.append(
            f"| `{tc.test_id}` | {tc.module} | {tc.stage} | **{tc.status}** | {tc.expected_result} | {tc.actual_result} | `{tc.evidence_location}` |"
        )
    if manifest.failure_summaries:
        lines.extend(["", "## Failure / Blocker Summaries", ""])
        for item in manifest.failure_summaries:
            lines.append(f"- {item}")

    md_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return json_path, md_path
