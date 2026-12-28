#!/usr/bin/env python3
"""
SDN Sentinel — Idempotent Infrastructure Bootstrap Manager (Phase 6 / v8.1)
Responsibility: Manages Layer 1 (Infrastructure) — Docker daemon, OVS service, OVS bridge s1,
                virtual veth interfaces (ovs-wan <-> ovs-router), and NAT/iptables rules.
Inputs: BootstrapContext and environment configuration.
Outputs: Boolean readiness assertions and structured status dictionaries.
Dependencies: None (root layer).
Side effects: Mutates Linux networking stack, iptables rules, and OVS bridge topology.
Recovery strategy: Delegates all infrastructure mutations and restarts to RecoveryManager.
"""

import dataclasses
import datetime
import errno
import fcntl
import hashlib
import hmac
import ipaddress
import json
import logging
import math
import os
import re
import shlex
import stat
import subprocess
import sys
import uuid
from typing import Tuple, Optional, List, Dict, Any, Callable

_REPO_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
if _REPO_ROOT not in sys.path:
    sys.path.insert(0, _REPO_ROOT)

from brain.bootstrap.context import BootstrapContext
from brain.bootstrap.retry import RetryPolicy, FatalError
from brain.monitoring.logger import structured_logger
from brain.common.constants import (
    MANAGER_INFRASTRUCTURE, STATE_UNINITIALIZED, STATE_VERIFYING,
    STATE_ENSURING, STATE_READY, STATE_FAILED
)
from brain.bootstrap.base_manager import BaseManager

logger = logging.getLogger(__name__)
GATEWAY_ROUTER_MAC = "6e:8c:20:2a:6f:11"

SENTINEL_CHAIN_DOCKER_USER = "SENTINEL-DOCKER-USER"
SENTINEL_CHAIN_INPUT = "SENTINEL-INPUT"
SENTINEL_CHAIN_ISOLATE = "SENTINEL-ISOLATE"
SENTINEL_CHAINS = (
    SENTINEL_CHAIN_DOCKER_USER,
    SENTINEL_CHAIN_INPUT,
    SENTINEL_CHAIN_ISOLATE,
)

# Explicit denylist of selected IPv4 special-purpose, private, reserved and
# non-public destination ranges blocked for lab egress on ovs-router -> WAN.
SELECTED_IPV4_EGRESS_DENY_CIDRS = (
    "192.168.29.0/24",
    "0.0.0.0/8",
    "10.0.0.0/8",
    "100.64.0.0/10",
    "127.0.0.0/8",
    "169.254.0.0/16",
    "172.16.0.0/12",
    "192.0.0.0/24",
    "192.0.2.0/24",
    "192.88.99.0/24",
    "192.168.0.0/16",
    "198.18.0.0/15",
    "198.51.100.0/24",
    "203.0.113.0/24",
    "224.0.0.0/4",
    "240.0.0.0/4",
)

ACCEPT_RA_INTERFACES = ("ovs-router", "ovs-wan")
DHCP_SERVE_INTERFACE = "ovs-router"
REQUIRED_DHCP_EXCEPT_INTERFACES = ("lo", "ens33", "enx00e04c3a1890", "docker0")
DNSMASQ_CONF_PATH = "/etc/dnsmasq.conf"
_IFACE_NAME_RE = re.compile(r"^[A-Za-z0-9_.:-]+$")
STATE_SCHEMA_VERSION = 1
ATTESTATION_SCHEMA_VERSION = 1
MIN_ATTESTATION_KEY_BYTES = 32
ARCHIVE_MAX_COLLISION_RETRIES = 100


class FirewallHardeningError(FatalError, RuntimeError):
    """Fail-closed error aborting RetryPolicy loops immediately while preserving RuntimeError contract."""


@dataclasses.dataclass(frozen=True)
class FirewallPaths:
    """Paths and privilege expectations for firewall baseline state and attestation validation."""
    config_path: str = "/home/mahanth-s/sdnproject/config.json"
    state_dir: str = "/var/lib/sdn-sentinel"
    state_file: str = "/var/lib/sdn-sentinel/firewall_state.json"
    lock_file: str = "/var/lib/sdn-sentinel/.firewall_state.lock"
    attestation_dir: str = "/etc/sdn-sentinel"
    attestation_file: str = "/etc/sdn-sentinel/ip6_forward_baseline.json"
    attestation_key_file: str = "/etc/sdn-sentinel/baseline_attestation.key"
    boot_id_path: str = "/proc/sys/kernel/random/boot_id"
    machine_id_path: str = "/etc/machine-id"
    ipv6_sysctl_root: str = "/proc/sys/net/ipv6/conf"
    ipv4_forward_path: str = "/proc/sys/net/ipv4/ip_forward"
    expected_uid: int = 0
    expected_gid: int = 0
    enforce_root_ownership: bool = True
    use_sudo_for_state: bool = True
    tmp_path_provider: Optional[Callable[[str, str], str]] = None
    max_archive_attempts: int = ARCHIVE_MAX_COLLISION_RETRIES


def run_cmd(cmd: str, timeout: int = 10) -> Tuple[str, str, int]:
    try:
        res = subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=timeout)
        return res.stdout.strip(), res.stderr.strip(), res.returncode
    except Exception as e:
        return "", str(e), -1


def _reject_nonfinite_json(token: str) -> Any:
    raise ValueError(f"Non-finite JSON constant rejected: {token}")


def _strict_json_loads(raw: str) -> Any:
    parsed = json.loads(raw, parse_constant=_reject_nonfinite_json)
    if not isinstance(parsed, dict):
        raise ValueError("JSON root must be an object")
    return parsed


def _canonical_json_bytes(payload: Dict[str, Any]) -> bytes:
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def _compute_state_checksum(record: Dict[str, Any]) -> str:
    body = {k: v for k, v in record.items() if k != "checksum_sha256"}
    return hashlib.sha256(_canonical_json_bytes(body)).hexdigest()


def _utc_now_iso() -> str:
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _fsync_dir(dir_path: str) -> None:
    dfd = os.open(dir_path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(dfd)
    finally:
        os.close(dfd)


def _verify_dir_secure(dir_path: str, paths: FirewallPaths) -> os.stat_result:
    try:
        st = os.lstat(dir_path)
    except FileNotFoundError as exc:
        raise FirewallHardeningError(f"Required directory missing: {dir_path}") from exc
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
        raise FirewallHardeningError(f"Security violation: {dir_path} must be a real directory (not a symlink)")
    if paths.enforce_root_ownership and st.st_uid != paths.expected_uid:
        raise FirewallHardeningError(
            f"Security violation: {dir_path} owner uid={st.st_uid}, expected uid={paths.expected_uid}"
        )
    if (st.st_mode & 0o022) != 0:
        raise FirewallHardeningError(
            f"Security violation: {dir_path} must not have group/world write bits (mode={oct(st.st_mode & 0o777)})"
        )
    return st


def _read_regular_file_strict(
    file_path: str,
    paths: FirewallPaths,
    require_mode_mask_zero: int = 0o177,
    require_uid_gid: bool = True,
) -> bytes:
    """Safely open regular non-symlink file via O_NOFOLLOW and validate lstat/fstat ownership & mode."""
    try:
        lst = os.lstat(file_path)
    except FileNotFoundError as exc:
        raise FirewallHardeningError(f"Required file missing: {file_path}") from exc
    if stat.S_ISLNK(lst.st_mode):
        raise FirewallHardeningError(f"Security violation: symlink not permitted at {file_path}")
    if not stat.S_ISREG(lst.st_mode):
        raise FirewallHardeningError(f"Security violation: {file_path} is not a regular file")

    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(file_path, flags)
    except OSError as exc:
        raise FirewallHardeningError(f"Failed to open {file_path} safely: {exc}") from exc

    try:
        fst = os.fstat(fd)
        if not stat.S_ISREG(fst.st_mode):
            raise FirewallHardeningError(f"Security violation: descriptor is not regular file ({file_path})")
        if (lst.st_ino, lst.st_dev) != (fst.st_ino, fst.st_dev):
            raise FirewallHardeningError(f"TOCTOU detected while opening {file_path}")
        if require_uid_gid and paths.enforce_root_ownership:
            if fst.st_uid != paths.expected_uid or fst.st_gid != paths.expected_gid:
                raise FirewallHardeningError(
                    f"Security violation: {file_path} owner {fst.st_uid}:{fst.st_gid} != "
                    f"{paths.expected_uid}:{paths.expected_gid}"
                )
        if (fst.st_mode & require_mode_mask_zero) != 0:
            raise FirewallHardeningError(
                f"Security violation: {file_path} permissions {oct(fst.st_mode & 0o777)} violate strict mode mask"
            )
        chunks: List[bytes] = []
        while True:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            chunks.append(chunk)
        return b"".join(chunks)
    finally:
        os.close(fd)


def _run_privileged_fw_op(op: str, payload: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """Execute state/attestation filesystem operation under root via sudo -n without exposing key material."""
    cmd = ["sudo", "-n", sys.executable, os.path.abspath(__file__), "--fw-state-op", op]
    raw_in = json.dumps(payload or {})
    res = subprocess.run(cmd, input=raw_in, capture_output=True, text=True, timeout=15)
    if res.returncode != 0:
        msg = (res.stderr or res.stdout or f"exit {res.returncode}").strip()
        raise FirewallHardeningError(msg)
    out = (res.stdout or "").strip()
    return json.loads(out) if out else {}


def validate_host_drop_attestation(paths: FirewallPaths) -> Dict[str, Any]:
    """
    Independently verify root-owned, machine-bound HMAC-SHA256 baseline attestation
    establishing that pre-Sentinel host ip6tables FORWARD policy is DROP.
    Never logs or exposes key material, and never generates or modifies key files.
    """
    if paths.use_sudo_for_state and os.geteuid() != 0:
        return _run_privileged_fw_op("validate-attestation")
    _verify_dir_secure(paths.attestation_dir, paths)
    att_bytes = _read_regular_file_strict(
        paths.attestation_file, paths, require_mode_mask_zero=0o177, require_uid_gid=True
    )
    key_bytes = _read_regular_file_strict(
        paths.attestation_key_file, paths, require_mode_mask_zero=0o177, require_uid_gid=True
    )
    if len(key_bytes) < MIN_ATTESTATION_KEY_BYTES:
        raise FirewallHardeningError(
            f"Baseline attestation key in {paths.attestation_key_file} has insufficient entropy (< {MIN_ATTESTATION_KEY_BYTES} bytes)"
        )

    try:
        doc = _strict_json_loads(att_bytes.decode("utf-8"))
    except Exception as exc:
        raise FirewallHardeningError(f"Malformed baseline attestation JSON in {paths.attestation_file}: {exc}") from exc

    required_keys = {
        "schema_version",
        "preexisting_ip6_forward_policy",
        "authority_source",
        "attested_at_utc",
        "host_machine_id_sha256",
        "reason",
        "hmac_sha256",
    }
    if not required_keys.issubset(doc.keys()):
        raise FirewallHardeningError(
            f"Baseline attestation missing required fields: {sorted(required_keys - set(doc.keys()))}"
        )

    sv = doc["schema_version"]
    if type(sv) is not int or sv != ATTESTATION_SCHEMA_VERSION:
        raise FirewallHardeningError(f"Unsupported baseline attestation schema_version: {sv!r}")
    if doc["preexisting_ip6_forward_policy"] != "DROP":
        raise FirewallHardeningError(
            f"Baseline attestation policy must be DROP, got {doc['preexisting_ip6_forward_policy']!r}"
        )
    auth_src = doc["authority_source"]
    if not isinstance(auth_src, str) or not auth_src.strip() or auth_src.strip() == "sentinel_runtime":
        raise FirewallHardeningError("Baseline attestation authority_source is invalid or runtime-generated")
    reason = doc["reason"]
    if not isinstance(reason, str) or not reason.strip():
        raise FirewallHardeningError("Baseline attestation reason must be a non-empty string")
    attested_at = doc["attested_at_utc"]
    if not isinstance(attested_at, str) or not attested_at.strip():
        raise FirewallHardeningError("Baseline attestation attested_at_utc must be non-empty ISO-8601 UTC")
    try:
        datetime.datetime.fromisoformat(attested_at.replace("Z", "+00:00"))
    except ValueError as exc:
        raise FirewallHardeningError(f"Invalid attested_at_utc timestamp: {attested_at!r}") from exc

    try:
        with open(paths.machine_id_path, "r", encoding="utf-8") as mf:
            machine_id = mf.read().strip()
    except OSError as exc:
        raise FirewallHardeningError(f"Unable to read {paths.machine_id_path} for attestation binding: {exc}") from exc
    if not machine_id:
        raise FirewallHardeningError(f"Host machine-id at {paths.machine_id_path} is empty")
    expected_mid_hash = hashlib.sha256(machine_id.encode("utf-8")).hexdigest()
    actual_mid_hash = doc["host_machine_id_sha256"]
    if not isinstance(actual_mid_hash, str) or not hmac.compare_digest(actual_mid_hash.lower(), expected_mid_hash):
        raise FirewallHardeningError("Baseline attestation host_machine_id_sha256 does not match this host")

    provided_hmac = doc["hmac_sha256"]
    if not isinstance(provided_hmac, str) or len(provided_hmac) != 64:
        raise FirewallHardeningError("Baseline attestation hmac_sha256 has invalid format")
    unsigned_body = {k: v for k, v in doc.items() if k != "hmac_sha256"}
    expected_hmac = hmac.new(key_bytes, _canonical_json_bytes(unsigned_body), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(provided_hmac.lower(), expected_hmac):
        raise FirewallHardeningError("Baseline attestation HMAC verification failed")

    return doc


def _validate_state_record(record: Any) -> Dict[str, Any]:
    if not isinstance(record, dict):
        raise FirewallHardeningError("Firewall state payload must be a JSON object")
    required = {
        "schema_version",
        "original_ip6_forward_policy",
        "target_ip6_forward_policy",
        "accept_ra_baseline",
        "state",
        "boot_id",
        "captured_at_utc",
        "updated_at_utc",
        "checksum_sha256",
    }
    if not required.issubset(record.keys()):
        raise FirewallHardeningError(
            f"Firewall state missing required keys: {sorted(required - set(record.keys()))}"
        )
    sv = record["schema_version"]
    if type(sv) is not int or sv != STATE_SCHEMA_VERSION:
        raise FirewallHardeningError(f"Unsupported firewall state schema_version: {sv!r}")
    if record["original_ip6_forward_policy"] not in ("ACCEPT", "DROP"):
        raise FirewallHardeningError(
            f"Invalid original_ip6_forward_policy: {record['original_ip6_forward_policy']!r}"
        )
    if record["target_ip6_forward_policy"] != "DROP":
        raise FirewallHardeningError(
            f"Invalid target_ip6_forward_policy: {record['target_ip6_forward_policy']!r}"
        )
    if record["state"] not in ("PENDING_APPLY", "ACTIVE"):
        raise FirewallHardeningError(f"Invalid firewall state lifecycle phase: {record['state']!r}")
    boot_id = record["boot_id"]
    if not isinstance(boot_id, str) or not boot_id.strip():
        raise FirewallHardeningError("Firewall state boot_id must be a non-empty string")
    ra_map = record["accept_ra_baseline"]
    if not isinstance(ra_map, dict):
        raise FirewallHardeningError("accept_ra_baseline must be a dictionary")
    for iface, val in ra_map.items():
        if iface not in ACCEPT_RA_INTERFACES or type(val) is not int or val not in (0, 1, 2):
            raise FirewallHardeningError(f"Invalid accept_ra_baseline entry: {iface!r}={val!r}")
    for ts_key in ("captured_at_utc", "updated_at_utc"):
        if not isinstance(record[ts_key], str) or not record[ts_key].strip():
            raise FirewallHardeningError(f"Firewall state {ts_key} must be a non-empty string")
    chk = record["checksum_sha256"]
    if not isinstance(chk, str) or len(chk) != 64:
        raise FirewallHardeningError("Firewall state checksum_sha256 has invalid format")
    expected_chk = _compute_state_checksum(record)
    if not hmac.compare_digest(chk.lower(), expected_chk):
        raise FirewallHardeningError("Firewall state checksum_sha256 mismatch (file corrupted or tampered)")
    return record


class _FirewallStateStore:
    """Manages locked, exclusive-temp atomic writes, verification, and collision-safe archival."""

    def __init__(self, paths: FirewallPaths):
        self.paths = paths
        self._lock_fd: Optional[int] = None

    def ensure_dir(self) -> None:
        if not os.path.lexists(self.paths.state_dir):
            if self.paths.enforce_root_ownership and os.geteuid() != 0 and self.paths.use_sudo_for_state:
                out, err, rc = run_cmd(
                    f"sudo -n install -d -m 0750 -o root -g mahanth-s {self.paths.state_dir}"
                )
                if rc != 0:
                    raise FirewallHardeningError(f"Failed to create state directory {self.paths.state_dir}: {err or out}")
            else:
                os.makedirs(self.paths.state_dir, mode=0o750, exist_ok=True)
                os.chmod(self.paths.state_dir, 0o750)
        _verify_dir_secure(self.paths.state_dir, self.paths)
        if not os.path.lexists(self.paths.lock_file) and self.paths.use_sudo_for_state and os.geteuid() != 0:
            _run_privileged_fw_op("init-lock")

    def acquire_lock(self) -> None:
        self.ensure_dir()
        if os.path.islink(self.paths.lock_file):
            raise FirewallHardeningError(f"Security violation: lock path is a symlink: {self.paths.lock_file}")
        flags = os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0)
        try:
            fd = os.open(self.paths.lock_file, flags, 0o660)
        except OSError as exc:
            raise FirewallHardeningError(f"Failed to open firewall state lock {self.paths.lock_file}: {exc}") from exc
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            os.close(fd)
            raise FirewallHardeningError(f"Security violation: lock file is not regular: {self.paths.lock_file}")
        fcntl.flock(fd, fcntl.LOCK_EX)
        self._lock_fd = fd

    def release_lock(self) -> None:
        if self._lock_fd is not None:
            try:
                fcntl.flock(self._lock_fd, fcntl.LOCK_UN)
            finally:
                os.close(self._lock_fd)
                self._lock_fd = None

    def read_if_exists(self) -> Optional[Dict[str, Any]]:
        if not os.path.lexists(self.paths.state_file):
            return None
        _verify_dir_secure(self.paths.state_dir, self.paths)
        raw = _read_regular_file_strict(
            self.paths.state_file, self.paths, require_mode_mask_zero=0o133, require_uid_gid=False
        )
        # Enforce owner uid and no group/world write bits on state_file
        lst = os.lstat(self.paths.state_file)
        if self.paths.enforce_root_ownership and lst.st_uid != self.paths.expected_uid:
            raise FirewallHardeningError(
                f"Security violation: {self.paths.state_file} owner uid={lst.st_uid}, expected {self.paths.expected_uid}"
            )
        try:
            parsed = _strict_json_loads(raw.decode("utf-8"))
        except Exception as exc:
            raise FirewallHardeningError(f"Malformed firewall state JSON at {self.paths.state_file}: {exc}") from exc
        return _validate_state_record(parsed)

    def _build_temp_path(self) -> str:
        if self.paths.tmp_path_provider is not None:
            return self.paths.tmp_path_provider(self.paths.state_dir, self.paths.state_file)
        return os.path.join(
            self.paths.state_dir,
            f".firewall_state.json.tmp.{os.getpid()}.{uuid.uuid4().hex[:8]}",
        )

    def write_atomic(self, record: Dict[str, Any], simulate_before_replace: Optional[Callable[[str], None]] = None) -> Dict[str, Any]:
        """Write and verify record atomically using O_CREAT|O_EXCL|O_NOFOLLOW without truncating collisions/symlinks."""
        if self.paths.use_sudo_for_state and os.geteuid() != 0 and simulate_before_replace is None and self.paths.tmp_path_provider is None:
            return _run_privileged_fw_op("write", {"record": record})
        _verify_dir_secure(self.paths.state_dir, self.paths)
        to_write = dict(record)
        to_write["checksum_sha256"] = _compute_state_checksum(to_write)
        _validate_state_record(to_write)

        if os.path.islink(self.paths.state_file):
            raise FirewallHardeningError(f"Security violation: destination is symlink: {self.paths.state_file}")

        tmp_path = self._build_temp_path()
        if os.path.dirname(os.path.abspath(tmp_path)) != os.path.abspath(self.paths.state_dir):
            raise FirewallHardeningError(f"Temporary state file must reside in {self.paths.state_dir}: {tmp_path}")

        payload_bytes = (json.dumps(to_write, indent=2, sort_keys=True) + "\n").encode("utf-8")
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
        created_by_us = False
        fd = -1
        try:
            try:
                fd = os.open(tmp_path, flags, 0o644)
            except (FileExistsError, OSError) as exc:
                raise FirewallHardeningError(
                    f"Exclusive temporary state creation refused at {tmp_path} (collision/symlink/error): {exc}"
                ) from exc
            created_by_us = True

            fst = os.fstat(fd)
            if not stat.S_ISREG(fst.st_mode):
                raise FirewallHardeningError(f"Security violation: opened temp file is not regular: {tmp_path}")
            if self.paths.enforce_root_ownership and fst.st_uid != self.paths.expected_uid:
                raise FirewallHardeningError(f"Security violation: temp file owner uid={fst.st_uid} != {self.paths.expected_uid}")
            os.fchmod(fd, 0o644)

            view = memoryview(payload_bytes)
            written = 0
            while written < len(payload_bytes):
                n = os.write(fd, view[written:])
                if n <= 0:
                    raise FirewallHardeningError("Short write while writing temporary firewall state file")
                written += n
            os.fsync(fd)
            os.close(fd)
            fd = -1

            if simulate_before_replace is not None:
                simulate_before_replace(tmp_path)

            if os.path.islink(self.paths.state_file):
                raise FirewallHardeningError(f"Security violation: destination became symlink: {self.paths.state_file}")
            os.replace(tmp_path, self.paths.state_file)
            created_by_us = False
            _fsync_dir(self.paths.state_dir)
        finally:
            if fd >= 0:
                try:
                    os.close(fd)
                except OSError:
                    pass
            if created_by_us:
                try:
                    if not os.path.islink(tmp_path):
                        os.unlink(tmp_path)
                except OSError:
                    pass

        verified = self.read_if_exists()
        if verified is None:
            raise FirewallHardeningError("Post-write firewall state verification failed: file disappeared")
        return verified

    def delete_after_restore(self) -> None:
        if self.paths.use_sudo_for_state and os.geteuid() != 0:
            _run_privileged_fw_op("delete")
            return
        if not os.path.lexists(self.paths.state_file):
            return
        if os.path.islink(self.paths.state_file):
            raise FirewallHardeningError(f"Refusing to unlink symlink at {self.paths.state_file}")
        os.unlink(self.paths.state_file)
        _fsync_dir(self.paths.state_dir)

    def archive_collision_safe(self, kind: str, record: Optional[Dict[str, Any]] = None) -> str:
        """Archive firewall_state.json atomically via os.link + unlink; never overwrite an existing archive."""
        if self.paths.use_sudo_for_state and os.geteuid() != 0:
            res = _run_privileged_fw_op("archive", {"kind": kind, "record": record})
            return str(res["archived_path"])
        _verify_dir_secure(self.paths.state_dir, self.paths)
        if not os.path.lexists(self.paths.state_file) or os.path.islink(self.paths.state_file):
            raise FirewallHardeningError(f"Cannot safely archive missing or symlinked state: {self.paths.state_file}")

        boot_tag = "unknownboot"
        if record and isinstance(record.get("boot_id"), str) and record["boot_id"].strip():
            boot_tag = re.sub(r"[^A-Za-z0-9_.-]+", "_", record["boot_id"].strip())[:36]
        ts_tag = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ")

        for seq in range(self.paths.max_archive_attempts):
            candidate = os.path.join(
                self.paths.state_dir,
                f"firewall_state.{kind}.{boot_tag}.{ts_tag}.{seq:03d}.json",
            )
            if os.path.lexists(candidate):
                continue
            try:
                os.link(self.paths.state_file, candidate)
            except FileExistsError:
                continue
            except OSError as exc:
                if exc.errno == errno.EEXIST:
                    continue
                raise FirewallHardeningError(f"Failed to archive firewall state collision-safely at {candidate}: {exc}") from exc

            _fsync_dir(self.paths.state_dir)
            os.unlink(self.paths.state_file)
            _fsync_dir(self.paths.state_dir)
            return candidate

        raise FirewallHardeningError(
            f"Archive collision exhaustion for kind={kind} boot={boot_tag} ts={ts_tag}; both existing archives and {self.paths.state_file} preserved"
        )

    def list_orphan_temps(self) -> List[str]:
        """Identify dead-PID regular temp files for audit logging without removing colliding/symlink files."""
        orphans: List[str] = []
        if not os.path.isdir(self.paths.state_dir) or os.path.islink(self.paths.state_dir):
            return orphans
        for name in sorted(os.listdir(self.paths.state_dir)):
            if not name.startswith(".firewall_state.json.tmp."):
                continue
            full = os.path.join(self.paths.state_dir, name)
            if os.path.islink(full):
                orphans.append(f"{full} (SYMLINK)")
                continue
            parts = name.split(".")
            # Format: .firewall_state.json.tmp.<pid>.<uuid8>
            pid_str = parts[4] if len(parts) >= 5 else ""
            if pid_str.isdigit():
                try:
                    os.kill(int(pid_str), 0)
                    continue
                except ProcessLookupError:
                    orphans.append(f"{full} (dead-pid={pid_str})")
                    continue
                except PermissionError:
                    continue
            orphans.append(full)
        return orphans


def _parse_iptables_s(dump: str) -> Dict[str, Any]:
    """Parse `iptables -S` or `ip6tables -S` output into policies, declared chains, and per-chain rules."""
    policies: Dict[str, str] = {}
    chains: set = set()
    rules: Dict[str, List[str]] = {}
    for raw_line in (dump or "").splitlines():
        line = raw_line.strip()
        if not line:
            continue
        if line.startswith("-P "):
            parts = line.split()
            if len(parts) >= 3:
                policies[parts[1]] = parts[2]
                chains.add(parts[1])
                rules.setdefault(parts[1], [])
        elif line.startswith("-N "):
            parts = line.split()
            if len(parts) >= 2:
                chains.add(parts[1])
                rules.setdefault(parts[1], [])
        elif line.startswith("-A "):
            parts = line.split(None, 2)
            if len(parts) >= 2:
                chain = parts[1]
                chains.add(chain)
                rules.setdefault(chain, []).append(line)
    return {"policies": policies, "chains": chains, "rules": rules}


def _find_jump_indices(chain_rules: List[str], target: str) -> List[int]:
    suffix = f"-j {target}"
    return [idx for idx, rule in enumerate(chain_rules) if rule.endswith(suffix) or f" {suffix} " in f" {rule} "]


def _has_sentinel_ipv6_hooks(parsed_v6: Dict[str, Any]) -> bool:
    for c in SENTINEL_CHAINS:
        if c in parsed_v6["chains"]:
            return True
    for chain_rules in parsed_v6["rules"].values():
        for rule in chain_rules:
            for c in SENTINEL_CHAINS:
                if f"-j {c}" in rule:
                    return True
    return False


def _verify_docker_hooks(parsed_v4: Dict[str, Any], parsed_v6: Dict[str, Any]) -> None:
    """Fail closed if required Docker chains or FORWARD jump ordering are missing in IPv4 or IPv6."""
    for chain in ("DOCKER-USER", "DOCKER-FORWARD", "DOCKER"):
        if chain not in parsed_v4["chains"]:
            raise FirewallHardeningError(f"IPv4 Docker preflight failed: missing required chain {chain}")
    v4_fwd = parsed_v4["rules"].get("FORWARD", [])
    v4_du = _find_jump_indices(v4_fwd, "DOCKER-USER")
    v4_df = _find_jump_indices(v4_fwd, "DOCKER-FORWARD")
    if not v4_du or not v4_df or v4_du[0] >= v4_df[0]:
        raise FirewallHardeningError(
            "IPv4 Docker preflight failed: FORWARD must invoke -j DOCKER-USER strictly before -j DOCKER-FORWARD"
        )

    for chain in ("DOCKER-USER", "DOCKER-FORWARD"):
        if chain not in parsed_v6["chains"]:
            raise FirewallHardeningError(f"IPv6 Docker preflight failed: missing required chain {chain}")
    v6_fwd = parsed_v6["rules"].get("FORWARD", [])
    v6_du = _find_jump_indices(v6_fwd, "DOCKER-USER")
    v6_df = _find_jump_indices(v6_fwd, "DOCKER-FORWARD")
    if not v6_du or not v6_df or v6_du[0] >= v6_df[0]:
        raise FirewallHardeningError(
            "IPv6 Docker preflight failed: FORWARD must invoke -j DOCKER-USER strictly before -j DOCKER-FORWARD"
        )


def _read_single_int_file(path: str, label: str) -> int:
    try:
        with open(path, "r", encoding="utf-8") as f:
            raw = f.read().strip()
        return int(raw)
    except Exception as exc:
        raise FirewallHardeningError(f"Unable to read integer {label} from {path}: {exc}") from exc


def _resolve_onos_target_cidr() -> str:
    out, _, rc = run_cmd("sudo -n docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' onos 2>/dev/null")
    candidate = out.strip()
    if rc == 0 and candidate:
        try:
            ip_obj = ipaddress.ip_address(candidate)
            if ip_obj.version == 4:
                return f"{ip_obj}/32"
        except ValueError:
            pass
    return "172.17.0.0/16"


def _build_desired_rules(wan_if: str, onos_target_cidr: str) -> Dict[str, Dict[str, List[str]]]:
    v4_isolate = [
        f"-i ovs-router -o {wan_if} -d {cidr} -j DROP"
        for cidr in SELECTED_IPV4_EGRESS_DENY_CIDRS
    ] + [
        f"-i {wan_if} -o ovs-router -m conntrack --ctstate NEW,INVALID -j DROP",
        "-j RETURN",
    ]
    v4_input = [
        f"-i {wan_if} -p tcp -m multiport --dports 5000,6653,8101,8181 -j DROP",
        "-i ovs-router -m conntrack --ctstate ESTABLISHED,RELATED --ctdir REPLY -j ACCEPT",
        "-i ovs-router -p udp --dport 67:68 -j ACCEPT",
        "-i ovs-router -p udp --dport 53 -j ACCEPT",
        "-i ovs-router -p tcp --dport 53 -j ACCEPT",
        "-i ovs-router -p icmp --icmp-type echo-request -j ACCEPT",
        "-i ovs-router -j DROP",
        "-j RETURN",
    ]
    v4_docker_user = [
        f"-i {wan_if} -d {onos_target_cidr} -j DROP",
        "-i ovs-router -o docker0 -j DROP",
        "-j RETURN",
    ]
    v6_docker_user = [
        "-i ovs-router -j DROP",
        "-o ovs-router -j DROP",
        "-j RETURN",
    ]
    v6_input = [
        f"-i {wan_if} -p tcp -m multiport --dports 5000,6653,8101,8181 -j DROP",
        "-i ovs-router -m conntrack --ctstate ESTABLISHED,RELATED --ctdir REPLY -j ACCEPT",
        "-i ovs-router -p ipv6-icmp -m icmpv6 --icmpv6-type 135 -j ACCEPT",
        "-i ovs-router -p ipv6-icmp -m icmpv6 --icmpv6-type 136 -j ACCEPT",
        "-i ovs-router -p ipv6-icmp -m icmpv6 --icmpv6-type 1 -j ACCEPT",
        "-i ovs-router -p ipv6-icmp -m icmpv6 --icmpv6-type 2 -j ACCEPT",
        "-i ovs-router -p ipv6-icmp -m icmpv6 --icmpv6-type 3 -j ACCEPT",
        "-i ovs-router -p ipv6-icmp -m icmpv6 --icmpv6-type 4 -j ACCEPT",
        "-i ovs-router -j DROP",
        "-j RETURN",
    ]
    return {
        "iptables": {
            SENTINEL_CHAIN_DOCKER_USER: v4_docker_user,
            SENTINEL_CHAIN_INPUT: v4_input,
            SENTINEL_CHAIN_ISOLATE: v4_isolate,
        },
        "ip6tables": {
            SENTINEL_CHAIN_DOCKER_USER: v6_docker_user,
            SENTINEL_CHAIN_INPUT: v6_input,
        },
    }


def _reconcile_sentinel_chain(binary: str, chain: str, specs: List[str], existing_chains: set) -> None:
    if chain not in existing_chains:
        _, err, rc = run_cmd(f"sudo -n {binary} -N {chain}")
        if rc != 0:
            raise FirewallHardeningError(f"Failed creating {binary} chain {chain}: {err}")
    else:
        _, err, rc = run_cmd(f"sudo -n {binary} -F {chain}")
        if rc != 0:
            raise FirewallHardeningError(f"Failed flushing {binary} chain {chain}: {err}")
    for spec in specs:
        _, err, rc = run_cmd(f"sudo -n {binary} -A {chain} {spec}")
        if rc != 0:
            raise FirewallHardeningError(f"Failed appending {binary} {chain} rule '{spec}': {err}")


def _ensure_head_jump(binary: str, parent_chain: str, target_chain: str, existing_rules: List[str]) -> None:
    indices = _find_jump_indices(existing_rules, target_chain)
    if indices == [0]:
        return
    for _ in range(len(indices)):
        run_cmd(f"sudo -n {binary} -D {parent_chain} -j {target_chain} 2>/dev/null")
    _, err, rc = run_cmd(f"sudo -n {binary} -I {parent_chain} 1 -j {target_chain}")
    if rc != 0:
        raise FirewallHardeningError(f"Failed inserting {binary} {parent_chain} jump -> {target_chain}: {err}")


def _detach_and_delete_sentinel_chains(binary: str, parsed: Dict[str, Any]) -> None:
    for parent_chain, targets in (
        ("DOCKER-USER", (SENTINEL_CHAIN_DOCKER_USER,)),
        ("INPUT", (SENTINEL_CHAIN_INPUT,)),
        ("FORWARD", (SENTINEL_CHAIN_ISOLATE,)),
    ):
        existing = parsed["rules"].get(parent_chain, [])
        for target in targets:
            for _ in range(len(_find_jump_indices(existing, target))):
                run_cmd(f"sudo -n {binary} -D {parent_chain} -j {target} 2>/dev/null")
    for chain in SENTINEL_CHAINS:
        if chain in parsed["chains"]:
            run_cmd(f"sudo -n {binary} -F {chain} 2>/dev/null")
            run_cmd(f"sudo -n {binary} -X {chain} 2>/dev/null")


def _write_sysctl_value(sysctl_path: str, sysctl_key: str, value: int, use_sudo: bool) -> None:
    if use_sudo:
        _, err, rc = run_cmd(f"sudo -n sysctl -w {sysctl_key}={value} >/dev/null")
        if rc != 0:
            raise FirewallHardeningError(f"Failed setting {sysctl_key}={value}: {err}")
    else:
        with open(sysctl_path, "w", encoding="utf-8") as f:
            f.write(f"{value}\n")


def _read_accept_ra_map(paths: FirewallPaths) -> Dict[str, int]:
    result: Dict[str, int] = {}
    for iface in ACCEPT_RA_INTERFACES:
        p = os.path.join(paths.ipv6_sysctl_root, iface, "accept_ra")
        if os.path.exists(p):
            val = _read_single_int_file(p, f"{iface}.accept_ra")
            if val not in (0, 1, 2):
                raise FirewallHardeningError(f"Unexpected {iface}.accept_ra value {val} (expected 0/1/2)")
            result[iface] = val
    return result


class InfrastructureManager(BaseManager):
    """
    Idempotent manager for Layer 1 (Infrastructure): Docker, OVS, Virtual Interfaces, and Linux Routing.
    Invariance: Every method is strictly idempotent and safe for repeated sequential execution.
    """
    def __init__(
        self,
        context: Optional[BootstrapContext] = None,
        firewall_paths: Optional[FirewallPaths] = None,
    ):
        super().__init__(MANAGER_INFRASTRUCTURE, context)
        self.retry = RetryPolicy(attempts=3, delay=1.0)
        self.firewall_paths = firewall_paths or FirewallPaths()
        self._last_dhcp_status: str = "UNKNOWN"
        self._dnsmasq_conf_path: str = DNSMASQ_CONF_PATH
        self._dnsmasq_d_dir: str = "/etc/dnsmasq.d"

    def dependencies(self) -> List[str]:
        return []

    def get_wan_interface(self) -> str:
        """Retrieves WAN interface from config.json, defaulting to ens33."""
        try:
            with open(self.firewall_paths.config_path, "r", encoding="utf-8") as f:
                val = json.load(f).get("wan_interface", "ens33")
            if isinstance(val, str) and val.strip():
                return val.strip()
        except Exception:
            pass
        return "ens33"

    def ensure_docker_service(self) -> bool:
        """Asserts that the Docker daemon is active and responsive."""
        def _check():
            out, err, code = run_cmd("docker info >/dev/null 2>&1")
            if code == 0:
                return True
            run_cmd("sudo -n systemctl start docker 2>/dev/null")
            out, err, code = run_cmd("docker info >/dev/null 2>&1")
            return code == 0
            
        return self.retry.execute(_check, action_name="Ensure Docker Service")

    def ensure_ovs_service(self) -> bool:
        """Asserts that Open vSwitch service is running."""
        def _check():
            out, err, code = run_cmd("systemctl is-active --quiet openvswitch-switch")
            if code == 0:
                return True
            run_cmd("sudo -n systemctl start openvswitch-switch")
            out, err, code = run_cmd("systemctl is-active --quiet openvswitch-switch")
            return code == 0
            
        return self.retry.execute(_check, action_name="Ensure OVS Service")

    def ensure_ovs_bridge(self, bridge: str = "s1") -> bool:
        """Idempotent bridge check/creation.

        WHY DATAPATH-ID PINNING:
          Without an explicit datapath-id, OVS derives the DPID from the bridge's
          MAC address. For bridge s1 this yields e.g. of:000000e04c3a1890.
          TopologyManager's ensure_switch_discovered() polls for of:0000000000000001.
          This mismatch causes a permanent topology failure. Setting
          other-config:datapath-id=0000000000000001 forces ONOS to discover the
          switch as of:0000000000000001 regardless of bridge MAC.
        """
        def _check():
            out, err, code = run_cmd(f"sudo -n ovs-vsctl br-exists {bridge}")
            if code != 0:
                logger.info(f"🌉 Bridge {bridge} missing. Creating...")
                out_add, err_add, code_add = run_cmd(f"sudo -n ovs-vsctl add-br {bridge}")
                if code_add != 0:
                    raise RuntimeError(f"Failed to create bridge {bridge}: {err_add}")

            # Pin the datapath-id so ONOS always discovers this as of:0000000000000001
            out_dpid, _, _ = run_cmd(f"sudo -n ovs-vsctl get bridge {bridge} other-config:datapath-id 2>/dev/null")
            if out_dpid != "0000000000000001":
                logger.info(f"🔒 Setting {bridge} datapath-id -> 0000000000000001...")
                run_cmd(f"sudo -n ovs-vsctl set bridge {bridge} other-config:datapath-id=0000000000000001")

            run_cmd(f"sudo -n ip link set {bridge} up")
            return True

        return self.retry.execute(_check, action_name=f"Ensure OVS Bridge {bridge}")

    def ensure_veth_pairs(self) -> bool:
        """Idempotent veth pair (ovs-wan <-> ovs-router), physical interface attachment, and IP configuration."""
        def _check():
            import json, os
            
            out_wan, _, c1 = run_cmd("ip link show ovs-wan 2>/dev/null")
            out_rt, _, c2 = run_cmd("ip link show ovs-router 2>/dev/null")
            
            if c1 != 0 or c2 != 0:
                logger.info("🌐 Recreating veth interfaces ovs-wan <-> ovs-router...")
                run_cmd("sudo -n ip link del ovs-router 2>/dev/null || true")
                run_cmd("sudo -n ip link del ovs-wan 2>/dev/null || true")
                out_add, err_add, code_add = run_cmd("sudo -n ip link add ovs-wan type veth peer name ovs-router")
                if code_add != 0:
                    raise RuntimeError(f"Failed to create veth pair: {err_add}")
            
            out_ports, _, _ = run_cmd("sudo -n ovs-vsctl list-ports s1")
            existing_ports = out_ports.splitlines()
            
            if "ovs-wan" not in existing_ports:
                run_cmd("sudo -n ovs-vsctl add-port s1 ovs-wan")

            cur_mac, _, cur_code = run_cmd("cat /sys/class/net/ovs-router/address 2>/dev/null")
            if cur_code == 0 and cur_mac.strip().lower() != GATEWAY_ROUTER_MAC:
                logger.info(f"🔒 Pinning gateway ovs-router MAC {cur_mac.strip()} -> {GATEWAY_ROUTER_MAC}")
                run_cmd("sudo -n ip link set dev ovs-router down")
                _, err_mac, code_mac = run_cmd(f"sudo -n ip link set dev ovs-router address {GATEWAY_ROUTER_MAC}")
                if code_mac != 0:
                    logger.warning(f"⚠️ Failed pinning ovs-router MAC to {GATEWAY_ROUTER_MAC}: {err_mac}")

            run_cmd("sudo -n ip link set ovs-wan up")
            run_cmd("sudo -n ip link set ovs-router up")
            
            out_ip, _, _ = run_cmd("ip addr show dev ovs-router")
            if "10.10.10.1/24" not in out_ip:
                run_cmd("sudo -n ip addr add 10.10.10.1/24 dev ovs-router 2>/dev/null || true")
                
            return True
            
        return self.retry.execute(_check, action_name="Ensure Veth Interfaces")

    def ensure_capture_interface(self) -> bool:
        """Idempotent discovery, validation, and attachment of physical ingress interface and mirror port."""
        def _check():
            import json, os, time
            config_path = "/home/mahanth-s/sdnproject/config.json"
            
            # --- 1. Mirror0 Setup (Sniffer Interface) ---
            logger.info("🔍 Configuring internal mirror0 interface for packet telemetry...")
            
            out_ports, _, _ = run_cmd("sudo -n ovs-vsctl list-ports s1")
            existing_ports = out_ports.splitlines()
            
            if "mirror0" not in existing_ports:
                logger.info("   → Creating internal port mirror0 on s1...")
                run_cmd("sudo -n ovs-vsctl add-port s1 mirror0 -- set Interface mirror0 type=internal")
            
            run_cmd("sudo -n ip link set mirror0 up")
            
            # Setup mirroring (all s1 traffic -> mirror0)
            logger.info("   → Configuring OVS mirror_all to mirror0...")
            run_cmd("sudo -n ovs-vsctl clear Bridge s1 mirrors 2>/dev/null || true")
            run_cmd(
                "sudo -n ovs-vsctl -- --id=@mirror0 get Port mirror0 "
                "-- --id=@m create Mirror name=mirror_all select-all=true output-port=@mirror0 "
                "-- set Bridge s1 mirrors=@m"
            )
            
            # --- 2. Physical Ingress Interface Setup ---
            logger.info("🔍 Resolving physical ingress interface...")
            
            physical_iface = None
            if os.path.exists(config_path):
                try:
                    with open(config_path, "r") as f:
                        physical_iface = json.load(f).get("physical_ingress_interface")
                except Exception:
                    pass
            
            if not physical_iface:
                logger.info("   → No physical_ingress_interface configured. Running in Simulation Mode (Mininet).")
                if self.context:
                    self.context.update_state("Infrastructure", physical_ingress_interface=None, simulation_mode=True)
                return True
                
            logger.info(f"   → Physical ingress interface selected: {physical_iface}")
            
            import json
            config_path = "/home/mahanth-s/sdnproject/config.json"
            mode = "development"
            try:
                with open(config_path, 'r') as f:
                    cfg = json.load(f)
                    mode = cfg.get("deployment_mode", "development")
            except Exception:
                pass
            from brain.deployment_profile import DeploymentProfile, physical_ingress_enabled
            profile = DeploymentProfile(mode, capture_interface=physical_iface)

            if not profile.attach_physical_interface or not physical_ingress_enabled():
                logger.info(
                    f"🛡️ Physical ingress interface {physical_iface} left DETACHED "
                    f"(SENTINEL_ATTACH_PHYSICAL_INGRESS is not explicitly enabled; mode={profile.mode})."
                )
                if self.context:
                    self.context.update_state(
                        "Infrastructure",
                        physical_ingress_interface=profile.capture_interface,
                    )
                return True

            protected_interfaces = ["ovs-router", "ovs-wan", "s1", "lo", "docker0", "ovs-system"]
            
            # Dynamically identify the default WAN interface to protect it
            wan_iface_out, _, _ = run_cmd("ip route show default")
            wan_iface = None
            if wan_iface_out:
                parts = wan_iface_out.split()
                if "dev" in parts:
                    wan_iface = parts[parts.index("dev") + 1]
            
            if wan_iface and physical_iface == wan_iface:
                logger.warning(f"⚠️ FATAL ARCHITECTURE PREVENTION: Interface {physical_iface} is the active host WAN interface! Refusing to enslave it to OVS to preserve host management connectivity.")
                # Bypass OVS attachment to keep the interface safe
                if self.context:
                    self.context.update_state("Infrastructure", physical_ingress_interface=physical_iface, simulation_mode=False)
                return "PROTECTED_WAN_INTERFACE_SKIPPED"

            if physical_iface in protected_interfaces:
                logger.error(f"❌ Physical ingress interface cannot be a protected interface: {physical_iface}")
                return False
                
            # Wait up to 30s for USB physical ingress NIC enumeration during cold boot
            # (fixes sdn-sentinel.service exit=10 race without altering OVS logic).
            if run_cmd(f"ip link show {physical_iface}")[2] != 0:
                import time as _time
                wait_limit_s = 30
                logger.info(f"⏳ Waiting up to {wait_limit_s}s for physical ingress interface {physical_iface} to enumerate...")
                for _i in range(wait_limit_s):
                    _time.sleep(1.0)
                    if run_cmd(f"ip link show {physical_iface}")[2] == 0:
                        logger.info(f"✓ Physical ingress interface {physical_iface} appeared after {_i + 1}s.")
                        break
            if run_cmd(f"ip link show {physical_iface}")[2] != 0:
                logger.error(f"❌ Configured physical ingress interface does not exist in OS: {physical_iface}")
                return False

            out, _, code = run_cmd(f"ip link show {physical_iface}")
            if "state DOWN" in out:
                logger.info(f"🔌 Interface {physical_iface} is DOWN. Bringing it UP...")
                run_cmd(f"sudo -n ip link set {physical_iface} up")

            br, _, code = run_cmd(f"sudo -n ovs-vsctl port-to-br {physical_iface} 2>/dev/null")
            if code == 0 and br != "s1":
                logger.error(f"❌ Interface {physical_iface} is already attached to bridge {br}.")
                return False

            out_ports, _, _ = run_cmd("sudo -n ovs-vsctl list-ports s1")
            existing_ports = out_ports.splitlines()
            
            if physical_iface not in existing_ports:
                logger.info(f"🔌 Attaching physical ingress interface {physical_iface} to s1...")
                out_add, err_add, code_add = run_cmd(f"sudo -n ovs-vsctl add-port s1 {physical_iface}")
                if code_add != 0:
                    logger.error(f"❌ Failed to attach {physical_iface}: {err_add}")
                    return False

            run_cmd(f"sudo -n ip link set {physical_iface} up")
            
            if self.context:
                self.context.update_state("Infrastructure", physical_ingress_interface=physical_iface if profile.attach_physical_interface else profile.capture_interface, simulation_mode=False)
            return True

        return self.retry.execute(_check, action_name="Ensure Capture Interfaces")


    def _read_boot_id(self) -> str:
        try:
            with open(self.firewall_paths.boot_id_path, "r", encoding="utf-8") as f:
                val = f.read().strip()
        except OSError as exc:
            raise FirewallHardeningError(
                f"Unable to read kernel boot_id from {self.firewall_paths.boot_id_path}: {exc}"
            ) from exc
        if not val:
            raise FirewallHardeningError(f"Empty kernel boot_id in {self.firewall_paths.boot_id_path}")
        return val

    def _run_iptables_dump(self, binary: str) -> Dict[str, Any]:
        out, err, rc = run_cmd(f"sudo -n {binary} -S")
        if rc != 0:
            raise FirewallHardeningError(f"Failed reading live {binary} -S ruleset: {err or out}")
        return _parse_iptables_s(out)

    def _apply_accept_ra_hardening(self) -> None:
        for iface in ACCEPT_RA_INTERFACES:
            p = os.path.join(self.firewall_paths.ipv6_sysctl_root, iface, "accept_ra")
            if os.path.exists(p):
                _write_sysctl_value(p, f"net.ipv6.conf.{iface}.accept_ra", 0, self.firewall_paths.use_sudo_for_state)

    def _restore_accept_ra(self, accept_ra_baseline: Dict[str, int]) -> None:
        for iface, orig_val in accept_ra_baseline.items():
            p = os.path.join(self.firewall_paths.ipv6_sysctl_root, iface, "accept_ra")
            if os.path.exists(p):
                _write_sysctl_value(
                    p, f"net.ipv6.conf.{iface}.accept_ra", int(orig_val), self.firewall_paths.use_sudo_for_state
                )

    def _verify_post_setup(
        self,
        wan_if: str,
        onos_target_cidr: str,
        desired: Dict[str, Dict[str, List[str]]],
    ) -> None:
        ip6_fwd_sys = _read_single_int_file(
            os.path.join(self.firewall_paths.ipv6_sysctl_root, "all", "forwarding"),
            "net.ipv6.conf.all.forwarding",
        )
        if ip6_fwd_sys != 0:
            raise FirewallHardeningError(f"Post-setup check failed: net.ipv6.conf.all.forwarding={ip6_fwd_sys} != 0")

        v4 = self._run_iptables_dump("iptables")
        v6 = self._run_iptables_dump("ip6tables")
        _verify_docker_hooks(v4, v6)

        if v6["policies"].get("FORWARD") != "DROP":
            raise FirewallHardeningError(
                f"Post-setup check failed: ip6tables FORWARD policy is {v6['policies'].get('FORWARD')!r}, expected 'DROP'"
            )

        for binary, parsed in (("iptables", v4), ("ip6tables", v6)):
            du_idx = _find_jump_indices(parsed["rules"].get("DOCKER-USER", []), SENTINEL_CHAIN_DOCKER_USER)
            if du_idx != [0]:
                raise FirewallHardeningError(
                    f"Post-setup check failed: {binary} DOCKER-USER jump {SENTINEL_CHAIN_DOCKER_USER} indices={du_idx}"
                )
            in_idx = _find_jump_indices(parsed["rules"].get("INPUT", []), SENTINEL_CHAIN_INPUT)
            if in_idx != [0]:
                raise FirewallHardeningError(
                    f"Post-setup check failed: {binary} INPUT jump {SENTINEL_CHAIN_INPUT} indices={in_idx}"
                )
            in_rules = parsed["rules"].get(SENTINEL_CHAIN_INPUT, [])
            has_ctdir_reply = any(
                "--ctdir REPLY" in r and ("ESTABLISHED,RELATED" in r or "RELATED,ESTABLISHED" in r) and "-j ACCEPT" in r
                for r in in_rules
            )
            if not has_ctdir_reply or not any("-i ovs-router -j DROP" in r for r in in_rules):
                raise FirewallHardeningError(
                    f"Post-setup check failed: {binary} {SENTINEL_CHAIN_INPUT} missing --ctdir REPLY or catch-all DROP"
                )

        v4_fwd = v4["rules"].get("FORWARD", [])
        idx_du = _find_jump_indices(v4_fwd, "DOCKER-USER")[0]
        idx_df = _find_jump_indices(v4_fwd, "DOCKER-FORWARD")[0]
        idx_iso = _find_jump_indices(v4_fwd, SENTINEL_CHAIN_ISOLATE)
        accept_indices = [
            i for i, r in enumerate(v4_fwd) if f"-i ovs-router -o {wan_if} -j ACCEPT" in r
        ]
        if len(idx_iso) != 1 or not accept_indices:
            raise FirewallHardeningError(
                f"Post-setup check failed: FORWARD missing {SENTINEL_CHAIN_ISOLATE} or ACCEPT rule"
            )
        if not (max(idx_du, idx_df) < idx_iso[0] < accept_indices[0]):
            raise FirewallHardeningError(
                f"Post-setup check failed: FORWARD ordering invalid (du={idx_du}, df={idx_df}, iso={idx_iso[0]}, accept={accept_indices[0]})"
            )

        iso_rules = v4["rules"].get(SENTINEL_CHAIN_ISOLATE, [])
        for cidr in SELECTED_IPV4_EGRESS_DENY_CIDRS:
            if not any(f"-d {cidr}" in r and "-j DROP" in r for r in iso_rules):
                raise FirewallHardeningError(f"Post-setup check failed: {SENTINEL_CHAIN_ISOLATE} missing CIDR {cidr}")

        du_v4_rules = v4["rules"].get(SENTINEL_CHAIN_DOCKER_USER, [])
        if not any(f"-d {onos_target_cidr}" in r and "-j DROP" in r for r in du_v4_rules):
            raise FirewallHardeningError(
                f"Post-setup check failed: {SENTINEL_CHAIN_DOCKER_USER} missing ONOS drop {onos_target_cidr}"
            )

    def ensure_routing_and_nat(
        self,
        _abort_stage: Optional[str] = None,
    ) -> bool:
        """
        Idempotent fail-closed IPv4 forwarding/NAT + IPv4/IPv6 firewall hardening
        with write-once atomic IPv6 FORWARD & accept_ra rollback-state lifecycle.
        """
        def _check():
            enable_internet_sharing = False
            mode = "development"
            wan_if = "ens33"
            try:
                with open(self.firewall_paths.config_path, "r", encoding="utf-8") as f:
                    cfg = json.load(f)
                    enable_internet_sharing = cfg.get("enable_internet_sharing", False)
                    mode = cfg.get("deployment_mode", "development")
                    wan_if = cfg.get("wan_interface", "ens33")
            except Exception:
                pass

            from brain.deployment_profile import DeploymentProfile
            profile = DeploymentProfile(mode)

            if not profile.manage_host_network or not profile.enable_nat:
                logger.info(
                    f"🛡️ DeploymentProfile (mode={profile.mode}): Host networking managed by OS. Skipping NAT configuration."
                )
                return True

            if not enable_internet_sharing:
                logger.info("[INFO] Internet sharing is disabled in config. Skipping NAT configuration.")
                return True

            logger.info("[INFO] Configuring Internet routing & firewall hardening...")

            # Verify ovs-router & WAN availability
            out_rt, _, c_rt = run_cmd("ip link show ovs-router 2>/dev/null")
            out_ip, _, _ = run_cmd("ip addr show dev ovs-router 2>/dev/null")
            if c_rt != 0 or "state UP" not in out_rt or "10.10.10.1" not in out_ip:
                logger.warning("⚠️ ovs-router does not exist, is not UP, or lacks 10.10.10.1. Skipping NAT configuration.")
                return True

            wan_if = self.get_wan_interface() or wan_if
            out_wan, _, c_wan = run_cmd(f"ip link show {wan_if} 2>/dev/null")
            if c_wan != 0 or "state UP" not in out_wan:
                logger.warning("⚠️ Internet interface unavailable. Skipping NAT configuration.")
                return True

            # Non-mutating fail-closed preflight BEFORE any state/firewall/sysctl changes
            ip6_fwd = _read_single_int_file(
                os.path.join(self.firewall_paths.ipv6_sysctl_root, "all", "forwarding"),
                "net.ipv6.conf.all.forwarding",
            )
            if ip6_fwd != 0:
                raise FirewallHardeningError(
                    f"Fail-closed IPv6 guard: net.ipv6.conf.all.forwarding={ip6_fwd}, expected 0"
                )

            v4_pre = self._run_iptables_dump("iptables")
            v6_pre = self._run_iptables_dump("ip6tables")
            _verify_docker_hooks(v4_pre, v6_pre)

            live_ip6_policy = v6_pre["policies"].get("FORWARD")
            if live_ip6_policy not in ("ACCEPT", "DROP"):
                raise FirewallHardeningError(
                    f"Unable to establish unambiguous live ip6tables FORWARD policy: {live_ip6_policy!r}"
                )
            v6_hooks_present = _has_sentinel_ipv6_hooks(v6_pre)
            current_boot_id = self._read_boot_id()

            store = _FirewallStateStore(self.firewall_paths)
            store.acquire_lock()
            try:
                existing_state = store.read_if_exists()
                orphans = store.list_orphan_temps()
                if orphans:
                    logger.warning("⚠️ Orphaned temporary firewall state files present: %s", orphans)

                base_record: Dict[str, Any]
                if existing_state is None:
                    if v6_hooks_present:
                        raise FirewallHardeningError(
                            "Missing firewall_state.json while Sentinel IPv6 hooks are present; failing closed without assuming ACCEPT or DROP"
                        )
                    if live_ip6_policy == "DROP":
                        validate_host_drop_attestation(self.firewall_paths)
                    accept_ra_map = _read_accept_ra_map(self.firewall_paths)
                    now_ts = _utc_now_iso()
                    pending_payload = {
                        "schema_version": STATE_SCHEMA_VERSION,
                        "original_ip6_forward_policy": live_ip6_policy,
                        "target_ip6_forward_policy": "DROP",
                        "accept_ra_baseline": accept_ra_map,
                        "state": "PENDING_APPLY",
                        "boot_id": current_boot_id,
                        "captured_at_utc": now_ts,
                        "updated_at_utc": now_ts,
                    }
                    base_record = store.write_atomic(pending_payload)
                else:
                    if existing_state["boot_id"] == current_boot_id:
                        # Write-once guarantee: preserve original baseline verbatim across repeated startup
                        base_record = dict(existing_state)
                    else:
                        if v6_hooks_present or (
                            live_ip6_policy == "DROP" and existing_state["original_ip6_forward_policy"] == "ACCEPT"
                        ):
                            raise FirewallHardeningError(
                                f"Cross-boot Sentinel IPv6 hardening detected (boot_id {existing_state['boot_id']} != {current_boot_id}, "
                                f"saved original={existing_state['original_ip6_forward_policy']}); failing closed without overwriting baseline"
                            )
                        if live_ip6_policy == "DROP" and existing_state["original_ip6_forward_policy"] == "DROP":
                            validate_host_drop_attestation(self.firewall_paths)

                        store.archive_collision_safe("stale", existing_state)
                        accept_ra_map = _read_accept_ra_map(self.firewall_paths)
                        now_ts = _utc_now_iso()
                        pending_payload = {
                            "schema_version": STATE_SCHEMA_VERSION,
                            "original_ip6_forward_policy": live_ip6_policy,
                            "target_ip6_forward_policy": "DROP",
                            "accept_ra_baseline": accept_ra_map,
                            "state": "PENDING_APPLY",
                            "boot_id": current_boot_id,
                            "captured_at_utc": now_ts,
                            "updated_at_utc": now_ts,
                        }
                        base_record = store.write_atomic(pending_payload)

                if _abort_stage == "before_ip6_drop":
                    raise FirewallHardeningError("Simulated interruption before ip6tables -P FORWARD DROP")

                # Enable IPv4 forwarding
                ip_fwd_val = _read_single_int_file(self.firewall_paths.ipv4_forward_path, "net.ipv4.ip_forward")
                if ip_fwd_val == 0:
                    _write_sysctl_value(
                        self.firewall_paths.ipv4_forward_path,
                        "net.ipv4.ip_forward",
                        1,
                        self.firewall_paths.use_sudo_for_state,
                    )

                # Harden per-interface accept_ra & enforce ip6tables FORWARD DROP
                self._apply_accept_ra_hardening()
                if live_ip6_policy != "DROP":
                    _, err_p, rc_p = run_cmd("sudo -n ip6tables -P FORWARD DROP")
                    if rc_p != 0:
                        raise FirewallHardeningError(f"Failed setting ip6tables -P FORWARD DROP: {err_p}")

                if _abort_stage == "before_active_promote":
                    raise FirewallHardeningError("Simulated interruption after ip6tables -P FORWARD DROP before ACTIVE")

                onos_cidr = _resolve_onos_target_cidr()
                desired = _build_desired_rules(wan_if, onos_cidr)

                # Reconcile Sentinel chains cleanly
                for chain, specs in desired["iptables"].items():
                    _reconcile_sentinel_chain("iptables", chain, specs, v4_pre["chains"])
                for chain, specs in desired["ip6tables"].items():
                    _reconcile_sentinel_chain("ip6tables", chain, specs, v6_pre["chains"])

                # Head jumps in DOCKER-USER & INPUT (IPv4 & IPv6) preserving non-Sentinel rules
                _ensure_head_jump("iptables", "DOCKER-USER", SENTINEL_CHAIN_DOCKER_USER, v4_pre["rules"].get("DOCKER-USER", []))
                _ensure_head_jump("iptables", "INPUT", SENTINEL_CHAIN_INPUT, v4_pre["rules"].get("INPUT", []))
                _ensure_head_jump("ip6tables", "DOCKER-USER", SENTINEL_CHAIN_DOCKER_USER, v6_pre["rules"].get("DOCKER-USER", []))
                _ensure_head_jump("ip6tables", "INPUT", SENTINEL_CHAIN_INPUT, v6_pre["rules"].get("INPUT", []))

                # NAT MASQUERADE (scoped strictly to 10.10.10.0/24)
                nat_rule = f"-t nat -C POSTROUTING -s 10.10.10.0/24 -o {wan_if} -j MASQUERADE"
                if run_cmd(f"sudo -n iptables {nat_rule} 2>/dev/null")[2] != 0:
                    _, err_n, rc_n = run_cmd(
                        f"sudo -n iptables -t nat -A POSTROUTING -s 10.10.10.0/24 -o {wan_if} -j MASQUERADE"
                    )
                    if rc_n != 0:
                        raise FirewallHardeningError(f"Failed installing NAT MASQUERADE rule: {err_n}")

                # FORWARD ACCEPT & return rules (NetworkValidationManager compatible)
                fwd_accept = f"-i ovs-router -o {wan_if} -j ACCEPT"
                if run_cmd(f"sudo -n iptables -C FORWARD {fwd_accept} 2>/dev/null")[2] != 0:
                    _, err_f1, rc_f1 = run_cmd(f"sudo -n iptables -A FORWARD {fwd_accept}")
                    if rc_f1 != 0:
                        raise FirewallHardeningError(f"Failed installing FORWARD accept rule: {err_f1}")

                c_ret1 = run_cmd(
                    f"sudo -n iptables -C FORWARD -i {wan_if} -o ovs-router -m state --state ESTABLISHED,RELATED -j ACCEPT 2>/dev/null"
                )[2]
                c_ret2 = run_cmd(
                    f"sudo -n iptables -C FORWARD -i {wan_if} -o ovs-router -m state --state RELATED,ESTABLISHED -j ACCEPT 2>/dev/null"
                )[2]
                if c_ret1 != 0 and c_ret2 != 0:
                    _, err_f2, rc_f2 = run_cmd(
                        f"sudo -n iptables -A FORWARD -i {wan_if} -o ovs-router -m state --state ESTABLISHED,RELATED -j ACCEPT"
                    )
                    if rc_f2 != 0:
                        raise FirewallHardeningError(f"Failed installing FORWARD return rule: {err_f2}")

                # Position SENTINEL-ISOLATE strictly after DOCKER-USER/DOCKER-FORWARD and before FORWARD ACCEPT
                v4_mid = self._run_iptables_dump("iptables")
                v4_fwd_rules = v4_mid["rules"].get("FORWARD", [])
                idx_du = _find_jump_indices(v4_fwd_rules, "DOCKER-USER")[0]
                idx_df = _find_jump_indices(v4_fwd_rules, "DOCKER-FORWARD")[0]
                idx_iso = _find_jump_indices(v4_fwd_rules, SENTINEL_CHAIN_ISOLATE)
                idx_acc = [i for i, r in enumerate(v4_fwd_rules) if f"-i ovs-router -o {wan_if} -j ACCEPT" in r][0]
                if not (len(idx_iso) == 1 and max(idx_du, idx_df) < idx_iso[0] < idx_acc):
                    for _ in range(len(idx_iso)):
                        run_cmd(f"sudo -n iptables -D FORWARD -j {SENTINEL_CHAIN_ISOLATE} 2>/dev/null")
                    v4_clean = self._run_iptables_dump("iptables")["rules"].get("FORWARD", [])
                    after_docker = max(_find_jump_indices(v4_clean, "DOCKER-USER")[0], _find_jump_indices(v4_clean, "DOCKER-FORWARD")[0])
                    insert_pos_1based = after_docker + 2  # immediately after DOCKER-FORWARD (1-indexed)
                    _, err_iso, rc_iso = run_cmd(f"sudo -n iptables -I FORWARD {insert_pos_1based} -j {SENTINEL_CHAIN_ISOLATE}")
                    if rc_iso != 0:
                        raise FirewallHardeningError(f"Failed inserting FORWARD jump -> {SENTINEL_CHAIN_ISOLATE}: {err_iso}")

                # Post-setup verification BEFORE ACTIVE promotion
                self._verify_post_setup(wan_if, onos_cidr, desired)

                # Promote PENDING_APPLY -> ACTIVE cloning original record fields verbatim
                if base_record["state"] != "ACTIVE":
                    active_payload = {
                        "schema_version": base_record["schema_version"],
                        "original_ip6_forward_policy": base_record["original_ip6_forward_policy"],
                        "target_ip6_forward_policy": base_record["target_ip6_forward_policy"],
                        "accept_ra_baseline": dict(base_record["accept_ra_baseline"]),
                        "state": "ACTIVE",
                        "boot_id": base_record["boot_id"],
                        "captured_at_utc": base_record["captured_at_utc"],
                        "updated_at_utc": _utc_now_iso(),
                    }
                    store.write_atomic(active_payload)

                logger.info("[SUCCESS] Internet routing & hardened IPv4/IPv6 firewall initialized.")
                return True
            finally:
                store.release_lock()

        return self.retry.execute(_check, action_name="Ensure Routing & NAT")

    def unload_routing_and_nat(self) -> bool:
        """Symmetrically removes Sentinel-owned NAT, forwarding, isolation rules, and restores trustworthy IPv6 baselines."""
        logger.info("🧹 Removing Sentinel-owned NAT, forwarding, and isolation rules...")
        wan_if = self.get_wan_interface()

        # IPv4 NAT and FORWARD cleanup (never flush Docker chains)
        for _ in range(5):
            _, _, rc = run_cmd(f"sudo -n iptables -t nat -D POSTROUTING -s 10.10.10.0/24 -o {wan_if} -j MASQUERADE 2>/dev/null")
            if rc != 0:
                break
        for _ in range(5):
            _, _, rc = run_cmd(f"sudo -n iptables -D FORWARD -i ovs-router -o {wan_if} -j ACCEPT 2>/dev/null")
            if rc != 0:
                break
        for _ in range(5):
            r1 = run_cmd(
                f"sudo -n iptables -D FORWARD -i {wan_if} -o ovs-router -m state --state ESTABLISHED,RELATED -j ACCEPT 2>/dev/null"
            )[2]
            r2 = run_cmd(
                f"sudo -n iptables -D FORWARD -i {wan_if} -o ovs-router -m state --state RELATED,ESTABLISHED -j ACCEPT 2>/dev/null"
            )[2]
            if r1 != 0 and r2 != 0:
                break

        store = _FirewallStateStore(self.firewall_paths)
        store.acquire_lock()
        try:
            v4_pre = self._run_iptables_dump("iptables")
            v6_pre = self._run_iptables_dump("ip6tables")
            v6_hooks_present = _has_sentinel_ipv6_hooks(v6_pre)
            live_ip6_policy = v6_pre["policies"].get("FORWARD")

            # Always detach/delete Sentinel-owned chains cleanly across IPv4 & IPv6
            _detach_and_delete_sentinel_chains("iptables", v4_pre)
            _detach_and_delete_sentinel_chains("ip6tables", v6_pre)

            state_record = store.read_if_exists()  # raises FirewallHardeningError on malformed/symlink/bad SHA-256 without touching policy
            current_boot_id = self._read_boot_id()

            if state_record is None:
                if v6_hooks_present:
                    raise FirewallHardeningError(
                        "Missing firewall_state.json while Sentinel IPv6 hooks were active; hooks detached, ip6tables FORWARD policy preserved untouched (never guessing ACCEPT/DROP)"
                    )
                if live_ip6_policy == "DROP":
                    logger.warning(
                        "⚠️ firewall_state.json missing while ip6tables FORWARD policy is DROP (hooks absent); preserving DROP untouched."
                    )
                    return True
                return True

            if state_record["boot_id"] != current_boot_id:
                if v6_hooks_present or (
                    live_ip6_policy == "DROP" and state_record["original_ip6_forward_policy"] == "ACCEPT"
                ):
                    raise FirewallHardeningError(
                        f"Cross-boot Sentinel IPv6 hardening survived reboot (saved prior original={state_record['original_ip6_forward_policy']}); "
                        "Sentinel hooks detached, ip6tables FORWARD preserved for manual review"
                    )
                archived = store.archive_collision_safe("stale", state_record)
                logger.warning(
                    "⚠️ Archived stale prior-boot firewall state to %s; leaving current boot ip6tables FORWARD (%s) untouched.",
                    archived,
                    live_ip6_policy,
                )
                return True

            orig_policy = state_record["original_ip6_forward_policy"]
            target_policy = state_record["target_ip6_forward_policy"]

            # Same-boot consistency gate (if ACTIVE with original=DROP/target=DROP yet externally changed to ACCEPT)
            if state_record["state"] == "ACTIVE" and orig_policy == target_policy and live_ip6_policy != target_policy:
                conflict_path = store.archive_collision_safe("conflict", state_record)
                raise FirewallHardeningError(
                    f"Inconsistent IPv6 FORWARD state (state=ACTIVE original={orig_policy} live={live_ip6_policy}); "
                    f"archived conflict to {conflict_path} and preserved live policy untouched"
                )

            if live_ip6_policy != orig_policy:
                _, err_rp, rc_rp = run_cmd(f"sudo -n ip6tables -P FORWARD {orig_policy}")
                if rc_rp != 0:
                    raise FirewallHardeningError(f"Failed restoring ip6tables -P FORWARD {orig_policy}: {err_rp}")

            v6_post = self._run_iptables_dump("ip6tables")
            if v6_post["policies"].get("FORWARD") != orig_policy:
                raise FirewallHardeningError(
                    f"Post-restore verification failed: ip6tables FORWARD={v6_post['policies'].get('FORWARD')!r} != {orig_policy!r}"
                )

            self._restore_accept_ra(state_record["accept_ra_baseline"])
            store.delete_after_restore()
            logger.info("✅ Sentinel NAT, forwarding, isolation rules, and IPv6 baseline cleanly restored.")
            return True
        finally:
            store.release_lock()

    def _get_physical_ingress_interface(self) -> Optional[str]:
        """Retrieves physical_ingress_interface from config.json when present."""
        try:
            with open(self.firewall_paths.config_path, "r", encoding="utf-8") as f:
                val = json.load(f).get("physical_ingress_interface")
            if isinstance(val, str) and val.strip():
                return val.strip()
        except Exception:
            pass
        return None

    @staticmethod
    def _is_valid_iface_name(iface: str) -> bool:
        return bool(iface) and bool(_IFACE_NAME_RE.fullmatch(iface))

    @staticmethod
    def _should_skip_dynamic_dhcp_exclude(iface: str) -> bool:
        """Skip ovs-router (the sole served interface) and virtual switch/veth ports."""
        return (
            iface == DHCP_SERVE_INTERFACE
            or iface.startswith("ovs-")
            or iface.startswith("s1")
            or iface.startswith("mirror")
            or iface.startswith("veth")
        )

    @staticmethod
    def _scan_dnsmasq_conflicts(
        conf_path: str = DNSMASQ_CONF_PATH,
        conf_dir: str = "/etc/dnsmasq.d",
    ) -> List[str]:
        """Scan dnsmasq.conf and dnsmasq.d/* for directives that conflict with ovs-router isolation."""
        conflicts: List[str] = []
        allowed_listen_addrs = {"10.10.10.1", "127.0.0.1"}
        skip_suffixes = (".dpkg-dist", ".dpkg-old", ".dpkg-new")
        paths_to_scan: List[str] = []

        if os.path.isfile(conf_path) and not os.path.islink(conf_path):
            paths_to_scan.append(conf_path)
        if os.path.isdir(conf_dir) and not os.path.islink(conf_dir):
            for entry in sorted(os.listdir(conf_dir)):
                if entry == "README" or entry.endswith(skip_suffixes):
                    continue
                full = os.path.join(conf_dir, entry)
                if os.path.isfile(full) and not os.path.islink(full):
                    paths_to_scan.append(full)

        for fpath in paths_to_scan:
            try:
                with open(fpath, "r", encoding="utf-8", errors="replace") as fh:
                    for lineno, raw_line in enumerate(fh, 1):
                        stripped = raw_line.strip()
                        if not stripped or stripped.startswith("#") or "=" not in stripped:
                            continue
                        key, val = stripped.split("=", 1)
                        key = key.strip().lower()
                        val = val.strip()
                        if key == "except-interface" and val == DHCP_SERVE_INTERFACE:
                            conflicts.append(f"{fpath}:{lineno}: {stripped} (excludes served interface {DHCP_SERVE_INTERFACE})")
                        elif key == "interface" and val != DHCP_SERVE_INTERFACE:
                            conflicts.append(f"{fpath}:{lineno}: {stripped} (must only bind {DHCP_SERVE_INTERFACE})")
                        elif key == "listen-address":
                            addrs = [a.strip() for a in val.split(",") if a.strip()]
                            bad_addrs = [a for a in addrs if a not in allowed_listen_addrs]
                            if bad_addrs:
                                conflicts.append(f"{fpath}:{lineno}: {stripped} (disallowed listen-address: {','.join(bad_addrs)})")
            except OSError as exc:
                conflicts.append(f"{fpath}: unable to read for conflict scan ({exc})")

        return conflicts

    def _detect_dhcp_restart_deferral_reason(self, cgroup_path: str = "/proc/self/cgroup") -> Optional[str]:
        """Return a reason string when restarting dnsmasq could deadlock systemd ordering."""
        skip_flag = os.environ.get("SENTINEL_SKIP_DNSMASQ_RESTART", "").strip().lower()
        if skip_flag in ("1", "true", "yes"):
            return "SENTINEL_SKIP_DNSMASQ_RESTART env flag is set"

        in_systemd_flag = os.environ.get("SENTINEL_IN_SYSTEMD", "").strip().lower()
        if in_systemd_flag in ("1", "true", "yes"):
            return "SENTINEL_IN_SYSTEMD env flag is set"

        # Note: Do NOT key on INVOCATION_ID alone because desktop user shells inherit it.
        try:
            with open(cgroup_path, "r", encoding="utf-8") as f:
                cgroup_text = f.read()
            if "sdn-sentinel.service" in cgroup_text:
                return "running inside sdn-sentinel.service cgroup"
        except OSError:
            pass

        after_out, _, after_rc = run_cmd("systemctl show -p After --value dnsmasq.service 2>/dev/null")
        if after_rc == 0 and "sdn-sentinel.service" in after_out.split():
            state_out, _, state_rc = run_cmd("systemctl show -p ActiveState --value sdn-sentinel.service 2>/dev/null")
            if state_rc == 0 and state_out.strip() in ("activating", "reloading", "deactivating"):
                return (
                    f"dnsmasq.service is ordered After=sdn-sentinel.service while "
                    f"sdn-sentinel.service is {state_out.strip()}"
                )

        return None

    def ensure_dhcp_service(self) -> bool:
        """Idempotent DHCP isolation check and deadlock-safe service reconciliation."""
        dnsmasq_conf = getattr(self, "_dnsmasq_conf_path", DNSMASQ_CONF_PATH)
        dnsmasq_d_dir = getattr(self, "_dnsmasq_d_dir", "/etc/dnsmasq.d")
        quoted_conf = shlex.quote(dnsmasq_conf)

        def _append_directive(line: str) -> bool:
            _, err_app, rc_app = run_cmd(
                f"printf '%s\\n' {shlex.quote(line)} | sudo -n tee -a {quoted_conf} >/dev/null"
            )
            if rc_app != 0:
                logger.warning(f"⚠️ [DHCP] Failed appending '{line}' to {dnsmasq_conf}: {err_app}")
                return False
            return True

        def _check():
            if self.context and self.context.simulation_mode:
                logger.info("Simulation Mode detected. DHCP validation skipped.")
                self._last_dhcp_status = "SKIPPED_SIMULATION"
                return True

            changed = False
            config_error = False

            # Detect conflicting directives across dnsmasq.conf and dnsmasq.d/* before touching/restarting.
            conflicts = self._scan_dnsmasq_conflicts(dnsmasq_conf, dnsmasq_d_dir)
            if conflicts:
                logger.error(
                    "❌ [DHCP] Conflicting dnsmasq directives detected (refusing to restart):\n  %s",
                    "\n  ".join(conflicts),
                )
                config_error = True

            # Automatically fix the bind-dynamic / bind-interfaces conflict only when present.
            logger.info("🔧 Checking for dnsmasq configuration conflicts...")
            _, _, bd_rc = run_cmd(f"grep -qE '^[[:space:]]*bind-dynamic([[:space:]]|$)' {quoted_conf}")
            if bd_rc == 0:
                _, err_sed, sed_rc = run_cmd(
                    f"sudo -n sed -i 's/^[[:space:]]*bind-dynamic/#bind-dynamic/g' {quoted_conf}"
                )
                if sed_rc == 0:
                    changed = True
                else:
                    logger.warning(f"⚠️ [DHCP] Failed commenting bind-dynamic in {dnsmasq_conf}: {err_sed}")
                    config_error = True
            elif bd_rc != 1:
                logger.warning(f"⚠️ [DHCP] Unable to inspect {dnsmasq_conf} for bind-dynamic (exit {bd_rc}).")
                config_error = True

            # DHCP Isolation Hardening (check grep -q EXIT CODE, never stdout!).
            _, _, if_rc = run_cmd(
                f"grep -qE '^[[:space:]]*interface={re.escape(DHCP_SERVE_INTERFACE)}([[:space:]]|$)' {quoted_conf}"
            )
            if if_rc == 1:
                if _append_directive(f"interface={DHCP_SERVE_INTERFACE}"):
                    changed = True
                else:
                    config_error = True
            elif if_rc != 0:
                logger.warning(f"⚠️ [DHCP] Unable to inspect {dnsmasq_conf} for interface={DHCP_SERVE_INTERFACE} (exit {if_rc}).")
                config_error = True

            _, _, b_rc = run_cmd(f"grep -qE '^[[:space:]]*bind-interfaces([[:space:]]|$)' {quoted_conf}")
            if b_rc == 1:
                if _append_directive("bind-interfaces"):
                    changed = True
                else:
                    config_error = True
            elif b_rc != 0:
                logger.warning(f"⚠️ [DHCP] Unable to inspect {dnsmasq_conf} for bind-interfaces (exit {b_rc}).")
                config_error = True

            except_candidates: List[str] = list(REQUIRED_DHCP_EXCEPT_INTERFACES)
            wan_if = self.get_wan_interface()
            for cfg_iface in (wan_if if isinstance(wan_if, str) else None, self._get_physical_ingress_interface()):
                if cfg_iface and self._is_valid_iface_name(cfg_iface) and cfg_iface != DHCP_SERVE_INTERFACE:
                    except_candidates.append(cfg_iface)

            out_if, _, _ = run_cmd("ip -o link show | awk -F': ' '{print $2}' | cut -d'@' -f1")
            for raw_iface in out_if.splitlines():
                iface = raw_iface.strip()
                if not iface or not self._is_valid_iface_name(iface):
                    continue
                if self._should_skip_dynamic_dhcp_exclude(iface):
                    continue
                except_candidates.append(iface)

            seen_ifaces = set()
            for iface in except_candidates:
                if iface == DHCP_SERVE_INTERFACE or iface in seen_ifaces or not self._is_valid_iface_name(iface):
                    continue
                seen_ifaces.add(iface)
                _, _, chk_rc = run_cmd(
                    f"grep -qE '^[[:space:]]*except-interface={re.escape(iface)}([[:space:]]|$)' {quoted_conf}"
                )
                if chk_rc == 1:
                    if _append_directive(f"except-interface={iface}"):
                        changed = True
                    else:
                        config_error = True
                elif chk_rc != 0:
                    logger.warning(
                        f"⚠️ [DHCP] Unable to inspect {dnsmasq_conf} for except-interface={iface} (exit {chk_rc})."
                    )
                    config_error = True

            # MED-1: Never mask config_error as ACTIVE, RECOVERED, or DEFERRED_SYSTEMD, and never
            # restart dnsmasq solely due to config_error / conflicting directives.
            if config_error:
                self._last_dhcp_status = "CONFIG_ERROR"
                logger.error(
                    "❌ [DHCP] Configuration error/conflict detected in %s (or %s); "
                    "refusing to restart dnsmasq and reporting CONFIG_ERROR.",
                    dnsmasq_conf,
                    dnsmasq_d_dir,
                )
                return False

            # Check if systemd DHCP service is active.
            _, _, code_svc = run_cmd("systemctl is-active --quiet dnsmasq 2>/dev/null")
            if code_svc == 0 and not changed:
                logger.info("✅ [DHCP] dnsmasq systemd service is active and healthy")
                self._last_dhcp_status = "ACTIVE"
                return True

            # Never call `systemctl restart dnsmasq` when dnsmasq.service is ordered After=sdn-sentinel.service
            # during sdn-sentinel.service execution — that deadlocks systemd and stalls bootstrap for ~40s.
            defer_reason = self._detect_dhcp_restart_deferral_reason()
            if defer_reason:
                logger.warning(
                    "⚠️ [DHCP] Skipping 'systemctl restart dnsmasq' to avoid systemd After= deadlock (%s). "
                    "dnsmasq.service will start/reconcile after sdn-sentinel.service exits.",
                    defer_reason,
                )
                self._last_dhcp_status = "DEFERRED_SYSTEMD"
                return True

            logger.warning("⚠️ [DHCP] Restarting dnsmasq service to apply isolation rules...")
            _, err, code = run_cmd("sudo -n systemctl restart dnsmasq")

            import time
            time.sleep(2)  # Wait for it to bind

            _, _, code_svc2 = run_cmd("systemctl is-active --quiet dnsmasq 2>/dev/null")
            if code == 0 and code_svc2 == 0:
                logger.info("✅ [DHCP] dnsmasq systemd service recovered successfully")
                self._last_dhcp_status = "RECOVERED"
                return True

            # Log the specific error
            out_st, _, _ = run_cmd("systemctl status dnsmasq -l --no-pager")
            logger.error(
                f"❌ [DHCP] Failed to start dnsmasq service. DHCP authority is unavailable.\n"
                f"Restart output: {err}\nStatus: {out_st}"
            )
            self._last_dhcp_status = "FAILED"
            return False

        return self.retry.execute(_check, action_name="Ensure DHCP Service")

    def ensure(self) -> bool:
        """Executes full infrastructure layer bootstrap idempotently."""
        self.update_lifecycle_state(STATE_ENSURING)
        try:
            with structured_logger.log_action("Infrastructure", "InfrastructureManager", "ensure_docker_service"):
                self.ensure_docker_service()
            with structured_logger.log_action("Infrastructure", "InfrastructureManager", "ensure_ovs_service"):
                self.ensure_ovs_service()
            with structured_logger.log_action("Infrastructure", "InfrastructureManager", "ensure_ovs_bridge"):
                self.ensure_ovs_bridge("s1")
            with structured_logger.log_action("Infrastructure", "InfrastructureManager", "ensure_veth_pairs"):
                self.ensure_veth_pairs()
            start_capture = __import__("time").time()
            try:
                res = self.ensure_capture_interface()
                duration = int((__import__("time").time() - start_capture) * 1000)
                if res == "PROTECTED_WAN_INTERFACE_SKIPPED":
                    structured_logger.log_event("Infrastructure", "InfrastructureManager", "ensure_capture_interface", "SKIPPED_PROTECTED_WAN", duration)
                    logger.info("🛡️ ens33 is the protected host WAN/management interface; it is intentionally NOT attached to OVS.")
                else:
                    structured_logger.log_event("Infrastructure", "InfrastructureManager", "ensure_capture_interface", "SUCCESS", duration)
            except Exception as e:
                duration = int((__import__("time").time() - start_capture) * 1000)
                structured_logger.log_event("Infrastructure", "InfrastructureManager", "ensure_capture_interface", "FAILURE", duration, error=str(e))
                raise
            with structured_logger.log_action("Infrastructure", "InfrastructureManager", "ensure_routing_and_nat"):
                self.ensure_routing_and_nat()
                
            # Handle DHCP explicitly so we don't log SUCCESS if it fails or is deferred to systemd.
            start_dhcp_time = __import__("time").time()
            try:
                self.ensure_dhcp_service()
                dhcp_status = getattr(self, "_last_dhcp_status", "UNKNOWN")
                if dhcp_status == "DEFERRED_SYSTEMD":
                    dhcp_event = "DEFERRED_SYSTEMD"
                elif dhcp_status == "SKIPPED_SIMULATION":
                    dhcp_event = "SKIPPED_SIMULATION"
                else:
                    dhcp_event = "SUCCESS"
                structured_logger.log_event("Infrastructure", "InfrastructureManager", "ensure_dhcp_service", dhcp_event, int((__import__("time").time() - start_dhcp_time) * 1000))
            except Exception as dhcp_err:
                err_event = "CONFIG_ERROR" if getattr(self, "_last_dhcp_status", "") == "CONFIG_ERROR" else "DEGRADED"
                structured_logger.log_event("Infrastructure", "InfrastructureManager", "ensure_dhcp_service", err_event, int((__import__("time").time() - start_dhcp_time) * 1000), error=str(dhcp_err))
                logger.warning(f"⚠️ [DHCP] DHCP service status={err_event}: {dhcp_err}. Bootstrap will continue.")
                
            self.context.update_state("Infrastructure", docker_ready=True, last_error=None)
            self.update_lifecycle_state(STATE_READY)
            return True
        except Exception as e:
            self.context.update_state("Infrastructure", last_error=str(e), docker_ready=False)
            self.update_lifecycle_state(STATE_FAILED, error=str(e))
            logger.error(f"❌ [INFRASTRUCTURE-FAIL] Layer 1 bootstrap failed: {e}")
            raise

    def verify(self) -> bool:
        """Non-mutating verification check of infrastructure state."""
        self.update_lifecycle_state(STATE_VERIFYING)
        _, _, c_docker = run_cmd("docker info >/dev/null 2>&1")
        _, _, c_ovs = run_cmd("systemctl is-active --quiet openvswitch-switch")
        _, _, c_br = run_cmd("sudo -n ovs-vsctl br-exists s1")
        
        # Gateway Validation
        wan_if = self.get_wan_interface()
        out_rt, _, _ = run_cmd("ip link show ovs-router 2>/dev/null")
        out_ip, _, _ = run_cmd("ip addr show dev ovs-router 2>/dev/null")
        rt_exists = "state UP" in out_rt
        rt_ip = "10.10.10.1" in out_ip
        v_fwd, _, _ = run_cmd("cat /proc/sys/net/ipv4/ip_forward")
        ip_fwd = v_fwd.strip() == "1"
        _, _, c_nat = run_cmd(f"sudo -n iptables -t nat -C POSTROUTING -s 10.10.10.0/24 -o {wan_if} -j MASQUERADE 2>/dev/null")
        nat_ok = c_nat == 0
        _, _, c_filter = run_cmd(f"sudo -n iptables -C FORWARD -i ovs-router -o {wan_if} -j ACCEPT 2>/dev/null")
        filter_ok = c_filter == 0

        print("\nGateway Validation")
        print("──────────────────────────────")
        print(f"{'✓' if rt_exists else '✗'} ovs-router exists")
        print(f"{'✓' if rt_ip else '✗'} 10.10.10.1 assigned")
        print(f"{'✓' if ip_fwd else '✗'} ip_forward enabled")
        print(f"{'✓' if filter_ok else '✗'} FORWARD rule installed")
        print(f"{'✓' if nat_ok else '✗'} MASQUERADE rule installed")
        gateway_operational = rt_exists and rt_ip and ip_fwd and filter_ok and nat_ok
        print(f"{'✓' if gateway_operational else '✗'} Gateway operational\n")

        success = (c_docker == 0 and c_ovs == 0 and c_br == 0 and gateway_operational)
        self.update_lifecycle_state(STATE_READY if success else STATE_FAILED)
        return success

    def repair(self) -> bool:
        """Delegates repair execution to centralized RecoveryManager."""
        from brain.recovery.recovery_manager import RecoveryManager
        return RecoveryManager(self.context).repair_target(MANAGER_INFRASTRUCTURE, "all")

    def status(self) -> Dict[str, Any]:
        """Returns structured infrastructure status dictionary."""
        _, _, c_docker = run_cmd("docker info >/dev/null 2>&1")
        _, _, c_ovs = run_cmd("systemctl is-active --quiet openvswitch-switch")
        _, _, c_br = run_cmd("sudo -n ovs-vsctl br-exists s1")
        
        cap = None
        if self.context:
            try:
                cap = getattr(self.context, "physical_ingress_interface", None)
            except AttributeError:
                pass

        return {
            "name": MANAGER_INFRASTRUCTURE,
            "state": self.context.lifecycle_states.get(MANAGER_INFRASTRUCTURE, STATE_UNINITIALIZED),
            "docker_active": c_docker == 0,
            "ovs_active": c_ovs == 0,
            "bridge_s1_exists": c_br == 0,
            "capture_interface": cap,
        }

if __name__ == "__main__":
    import argparse
    logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
    parser = argparse.ArgumentParser(description="SDN Sentinel Infrastructure Manager")
    parser.add_argument(
        "--unload-firewall",
        action="store_true",
        help="Detach/remove Sentinel-owned IPv4/IPv6 firewall rules and restore trustworthy IPv6 baseline",
    )
    parser.add_argument(
        "--fw-state-op",
        choices=("init-lock", "write", "delete", "archive", "validate-attestation"),
        help=argparse.SUPPRESS,
    )
    args = parser.parse_args()

    if args.fw_state_op:
        try:
            default_paths = FirewallPaths(use_sudo_for_state=False)
            payload = json.loads(sys.stdin.read() or "{}")
            st_store = _FirewallStateStore(default_paths)
            if args.fw_state_op == "init-lock":
                st_store.ensure_dir()
                lfd = os.open(default_paths.lock_file, os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0), 0o660)
                os.fchmod(lfd, 0o660)
                try:
                    import pwd, grp  # noqa: F401
                    os.fchown(lfd, 0, grp.getgrnam("mahanth-s").gr_gid)
                except Exception:
                    pass
                os.close(lfd)
                print(json.dumps({"ok": True}))
            elif args.fw_state_op == "validate-attestation":
                att_doc = validate_host_drop_attestation(default_paths)
                # Return non-secret metadata only
                print(json.dumps({"preexisting_ip6_forward_policy": att_doc["preexisting_ip6_forward_policy"], "schema_version": att_doc["schema_version"]}))
            elif args.fw_state_op == "write":
                saved = st_store.write_atomic(payload["record"])
                print(json.dumps(saved))
            elif args.fw_state_op == "delete":
                st_store.delete_after_restore()
                print(json.dumps({"deleted": True}))
            elif args.fw_state_op == "archive":
                arc = st_store.archive_collision_safe(payload["kind"], payload.get("record"))
                print(json.dumps({"archived_path": arc}))
            sys.exit(0)
        except Exception as e:
            print(str(e), file=sys.stderr)
            sys.exit(13)

    mgr = InfrastructureManager()
    try:
        if args.unload_firewall:
            ok = mgr.unload_routing_and_nat()
            sys.exit(0 if ok else 12)
        success = mgr.ensure()
        sys.exit(0 if success else 10)
    except Exception as e:
        logger.error(f"Fatal error during infrastructure bootstrap/unload: {e}")
        sys.exit(12 if args.unload_firewall else 10)
