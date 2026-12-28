"""
SDN Sentinel — Dual Report Card Generator (Phase 6 / v8.1)
Responsibility: Generates both human-readable ASCII summaries (report.txt) and machine-readable
                structured telemetry (report.json) at the conclusion of every startup or repair run.
Inputs: BootstrapContext and per-layer execution timing dictionary.
Outputs: report.txt and report.json artifacts in run history and runtime/ directories.
Dependencies: brain.common.constants.
Side effects: Writes files to disk.
Recovery strategy: Safe fallbacks for missing timing or attribute data to ensure reporting never crashes.
"""

import os
import json
import logging
import pwd
import re
import uuid
from typing import Dict, Any, Tuple, Optional
from datetime import datetime, timezone
from brain.common.constants import CURRENT_SCHEMA_VERSION, BOOTSTRAP_VERSION

logger = logging.getLogger(__name__)

class BootstrapReport:
    """
    Generates standardized report cards summarizing startup readiness, health, and layer timing.
    """
    @staticmethod
    def _atomic_write_text(path: str, content: str) -> None:
        """Atomically write text via O_NOFOLLOW exclusive temp file and chown to SENTINEL_APP_USER if root."""
        target_dir = os.path.dirname(os.path.abspath(path))
        os.makedirs(target_dir, exist_ok=True)
        if os.path.islink(path):
            raise OSError(f"Refusing to overwrite symlink at {path}")
        tmp_path = os.path.join(target_dir, f".{os.path.basename(path)}.tmp.{os.getpid()}.{uuid.uuid4().hex[:8]}")
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
        payload = content.encode("utf-8")
        fd = -1
        created = False
        try:
            fd = os.open(tmp_path, flags, 0o644)
            created = True
            os.fchmod(fd, 0o644)
            view = memoryview(payload)
            written = 0
            while written < len(payload):
                n = os.write(fd, view[written:])
                if n <= 0:
                    raise OSError("Short write")
                written += n
            os.fsync(fd)
            os.close(fd)
            fd = -1
            if os.geteuid() == 0:
                app_user = os.environ.get("SENTINEL_APP_USER", "mahanth-s").strip()
                if re.fullmatch(r"[a-z_][a-z0-9_-]*", app_user):
                    try:
                        pw = pwd.getpwnam(app_user)
                        os.chown(tmp_path, pw.pw_uid, pw.pw_gid, follow_symlinks=False)
                    except KeyError:
                        logger.warning(f"SENTINEL_APP_USER '{app_user}' not found; leaving {path} owned by root.")
            if os.path.islink(path):
                raise OSError(f"Destination became symlink: {path}")
            os.replace(tmp_path, path)
            created = False
            dir_fd = os.open(target_dir, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
            try:
                os.fsync(dir_fd)
            finally:
                os.close(dir_fd)
        finally:
            if fd >= 0:
                try:
                    os.close(fd)
                except OSError:
                    pass
            if created and os.path.lexists(tmp_path) and not os.path.islink(tmp_path):
                try:
                    os.unlink(tmp_path)
                except OSError:
                    pass

    @staticmethod
    def generate(context: Any, layer_timings: Dict[str, float], output_dir: Optional[str] = None) -> Tuple[str, str]:
        output_dir = output_dir or context.run_dir
        os.makedirs(output_dir, exist_ok=True)
        runtime_dir = os.environ.get("SENTINEL_RUNTIME_DIR", "runtime")
        os.makedirs(runtime_dir, exist_ok=True)

        timestamp_str = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
        iso_str = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
        status = "READY" if context.is_fully_ready() else "FAILED"
        total_time = round(sum(layer_timings.values()), 2)
        
        # 1. Machine-Readable JSON Report
        report_json = {
            "schema": CURRENT_SCHEMA_VERSION,
            "version": BOOTSTRAP_VERSION,
            "timestamp": iso_str,
            "status": status,
            "health_score": getattr(context, "health_score", 0.0),
            "total_duration_sec": total_time,
            "layer_timings": layer_timings,
            "readiness_gates": {
                "docker_ready": context.docker_ready,
                "rest_ready": context.rest_ready,
                "karaf_ready": context.karaf_ready,
                "features_ready": context.features_ready,
                "ovs_ready": context.ovs_ready,
                "topology_ready": context.topology_ready,
                "backend_ready": context.backend_ready,
                "traffic_agent_ready": context.traffic_agent_ready,
                "dashboard_ready": context.dashboard_ready,
            },
            "last_error": getattr(context, "last_error", None)
        }
        
        json_path_history = os.path.join(output_dir, "report.json")
        runtime_dir = os.environ.get("SENTINEL_RUNTIME_DIR", "runtime")
        os.makedirs(runtime_dir, exist_ok=True)
        json_path_runtime = os.path.join(runtime_dir, "report.json")
        
        for path in [json_path_history, json_path_runtime]:
            try:
                BootstrapReport._atomic_write_text(path, json.dumps(report_json, indent=2) + "\n")
            except Exception as e:
                logger.debug(f"Failed to write report.json to {path}: {e}")
                
        # 2. Human-Readable ASCII Report Card
        lines = [
            "=" * 80,
            f"SDN SENTINEL — BOOTSTRAP REPORT CARD ({BOOTSTRAP_VERSION})",
            "=" * 80,
            f"Timestamp               : {timestamp_str}",
            f"Overall Status          : {status}",
            f"Health Score            : {getattr(context, 'health_score', 0.0)}/100",
            f"Total Execution Time    : {total_time}s",
            f"Last Recorded Error     : {getattr(context, 'last_error', 'None')}",
            "-" * 80,
            "LAYER EXECUTION BREAKDOWN & TIMINGS:",
        ]
        
        for idx, (layer_name, duration) in enumerate(layer_timings.items(), 1):
            state = context.lifecycle_states.get(layer_name, "READY" if status == "READY" else "UNKNOWN")
            pass_str = "PASS" if state == "READY" or status == "READY" else state
            lines.append(f"  [{idx}] {layer_name:<22} : {pass_str:<6} ({duration:>5.2f}s)")
            
        lines.extend([
            "-" * 80,
            "GATE READINESS SUMMARY:",
            f"  - Docker Service        : [{'OK' if context.docker_ready else 'FAIL'}]",
            f"  - REST API              : [{'OK' if context.rest_ready else 'FAIL'}]",
            f"  - Karaf Console         : [{'OK' if context.karaf_ready else 'FAIL'}]",
            f"  - OpenFlow Providers    : [{'OK' if context.features_ready else 'FAIL'}]",
            f"  - OVS Bridge            : [{'OK' if context.ovs_ready else 'FAIL'}]",
            f"  - Switch Discovery      : [{'OK' if context.topology_ready else 'FAIL'}]",
            f"  - Backend API           : [{'OK' if context.backend_ready else 'FAIL'}]",
            f"  - Traffic Agent         : [{'OK' if context.traffic_agent_ready else 'FAIL'}]",
            f"  - Dashboard UI          : [{'OK' if context.dashboard_ready else 'FAIL'}]",
            "=" * 80
        ])
        
        ascii_content = "\n".join(lines)
        txt_path_history = os.path.join(output_dir, "report.txt")
        runtime_dir = os.environ.get("SENTINEL_RUNTIME_DIR", "runtime")
        txt_path_runtime = os.path.join(runtime_dir, "report.txt")
        
        for path in [txt_path_history, txt_path_runtime]:
            try:
                BootstrapReport._atomic_write_text(path, ascii_content + "\n")
            except Exception as e:
                logger.debug(f"Failed to write report.txt to {path}: {e}")
                
        logger.info(f"📋 [REPORT-GENERATED] Dual report card written to {output_dir} and {runtime_dir}/")
        return txt_path_runtime, json_path_runtime
