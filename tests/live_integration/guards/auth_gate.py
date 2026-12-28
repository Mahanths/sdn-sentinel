"""Fail-closed authorization, disposable DB enforcement, and immutable SHA-256 baseline guards."""

from __future__ import annotations

import hashlib
import os
from pathlib import Path
from typing import Dict, List, Optional, Tuple


class AuthorizationGateError(PermissionError):
    """Raised when an operation attempts to cross an unauthorized deployment or preservation boundary."""


PROJECT_ROOT = Path(__file__).resolve().parents[2]

IMMUTABLE_CORE_5: Tuple[str, ...] = (
    "onos-security-app/pom.xml",
    "onos-security-app/src/main/java/org/sdnsentinel/security/model/PolicyCatalog.java",
    "onos-security-app/src/main/java/org/sdnsentinel/security/model/PredictionRecord.java",
    "onos-security-app/src/main/java/org/sdnsentinel/security/util/SecurityKryoNamespace.java",
    "onos-security-app/src/main/resources/protected-assets.json",
)

IMMUTABLE_TESTS_10: Tuple[str, ...] = (
    "tests/conftest.py",
    "tests/run_unit_tests.sh",
    "tests/test_c_python_boundaries.py",
    "tests/test_phase2_identity_regression.py",
    "tests/test_flows_bootstrap.py",
    "tests/test_bootstrap_architecture.py",
    "tests/test_fix_a_attribution.py",
    "tests/test_ml_and_db.py",
    "tests/test_phase_a_metadata.py",
    "tests/test_onos_gating_and_tiers.py",
)

PROTECTED_RUNTIME_PATHS: Tuple[str, ...] = (
    "sdnsentinel.db",
    "sdnsentinel_pre_rebuild_backup.db",
    "logs/audit.log",
    "models_v2",
    "models",
    "ml_training_v2",
)

FROZEN_WORKSPACES: Tuple[str, ...] = (
    "/home/mahanth-s/sdnproject_wp1_v2_isolated",
    "/home/mahanth-s/sdnproject_wp1_4_snapshot_20261126",
)


MODE_REQUIRED_GATE: Dict[str, int] = {
    "preflight": 1,
    "application-integration": 3,
    "trust-policy": 3,
    "manual-override": 3,
    "openflow-verification": 3,
    "dashboard-synchronization": 3,
    "persistence-recovery": 3,
    "single-node-acceptance": 3,
    "three-node-acceptance": 4,
    "fi-27": 5,
}


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fp:
        for chunk in iter(lambda: fp.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def snapshot_immutable_assets(project_root: Path = PROJECT_ROOT) -> Dict[str, str]:
    """Capture SHA-256 digests for protected static project files (core_5 + tests_10 + backup DB)."""
    hashes: Dict[str, str] = {}
    for rel in (*IMMUTABLE_CORE_5, *IMMUTABLE_TESTS_10, "sdnsentinel_pre_rebuild_backup.db", "logs/audit.log"):
        target = project_root / rel
        hashes[rel] = sha256_file(target) if target.exists() else "MISSING"
    return hashes


def verify_immutable_assets(before: Dict[str, str], project_root: Path = PROJECT_ROOT) -> Tuple[bool, List[str]]:
    """Verify no immutable baseline artifact drifted during a test run."""
    after = snapshot_immutable_assets(project_root)
    diffs: List[str] = []
    for rel, exp in before.items():
        act = after.get(rel, "MISSING")
        if act != exp:
            diffs.append(f"{rel}: expected={exp[:12]} actual={act[:12]}")
    return len(diffs) == 0, diffs


def assert_gate_authorized(
    mode: str,
    authorize_gate: Optional[int],
    owner_ack: Optional[str],
    read_only: bool = False,
    explicit_fi27_token: Optional[str] = None,
    single_node_receipt: Optional[Path] = None,
) -> int:
    """Fail closed unless requested execution mode satisfies its Gate boundary."""
    norm_mode = mode.strip().lower()
    if norm_mode not in MODE_REQUIRED_GATE:
        raise AuthorizationGateError(f"Unknown execution mode '{mode}'")

    required_gate = MODE_REQUIRED_GATE[norm_mode]
    if norm_mode == "preflight":
        if not read_only:
            raise AuthorizationGateError("Preflight mode must always run with --read-only.")
        return 1

    if authorize_gate is None or authorize_gate < required_gate:
        raise AuthorizationGateError(
            f"Mode '{norm_mode}' requires --authorize-gate {required_gate} (received {authorize_gate})."
        )
    if not owner_ack or not owner_ack.strip():
        raise AuthorizationGateError(
            f"Mode '{norm_mode}' requires explicit non-empty --owner-ack sign-off."
        )
    if norm_mode == "fi-27" and (not explicit_fi27_token or not explicit_fi27_token.strip()):
        raise AuthorizationGateError("FI-27 requires separate Gate 5 authorization and --explicit-fi27-token.")
    if norm_mode == "three-node-acceptance":
        if single_node_receipt is None or not single_node_receipt.exists():
            raise AuthorizationGateError(
                "Three-node acceptance requires a passing --single-node-receipt results.json before starting Gate 4."
            )
    return authorize_gate


def validate_disposable_db_path(db_path: Path, project_root: Path = PROJECT_ROOT) -> Path:
    """Ensure live persistence/recovery tests only ever target an isolated disposable SQLite file."""
    resolved = db_path.resolve()
    for protected_rel in PROTECTED_RUNTIME_PATHS:
        protected_abs = (project_root / protected_rel).resolve()
        if resolved == protected_abs or str(resolved).startswith(str(protected_abs) + os.sep):
            raise AuthorizationGateError(
                f"Refusing to run with protected database/asset path: {resolved}"
            )
    for ws in FROZEN_WORKSPACES:
        if str(resolved).startswith(str(Path(ws).resolve())):
            raise AuthorizationGateError(f"Refusing to write inside frozen workspace: {resolved}")
    return resolved

