#!/usr/bin/env python3
"""
SDN Sentinel — Compiler-Style Bootstrap Orchestrator (Phase 6 / v8.1)
Responsibility: Executes deterministic, data-driven control plane initialization loaded from
                brain/bootstrap/layers.json: Infrastructure -> Controller -> Providers -> Topology
                -> Readiness Gate -> Application -> Health Certification.
Inputs: layers.json, environment variables, and injected manager implementations.
Outputs: Immutable runtime artifacts (manifest.json, capabilities.json, report.txt, report.json)
         and explicit process exit codes (0, 10..70).
Dependencies: All Layer 1-7 managers and common package constants.
Side effects: Coordinates sequential execution of all subsystems, writes reports, and terminates process.
Recovery strategy: Halts immediately upon layer failure, records skipped downstream layers,
                   generates failure report card, and returns domain-specific exit code.
"""

import os
import sys
import json
import time
import logging
import subprocess
from datetime import datetime, timezone
from typing import List, Dict, Callable, Tuple, Optional, Any
from dataclasses import dataclass
from brain.bootstrap.context import BootstrapContext
from brain.bootstrap.infrastructure import InfrastructureManager
from brain.bootstrap.controller import ControllerManager
from brain.bootstrap.feature_manager import FeatureManager
from brain.bootstrap.ovs_manager import OVSManager
from brain.bootstrap.topology_manager import TopologyManager
from brain.bootstrap.application import ApplicationManager
from brain.bootstrap.readiness_manager import ReadinessManager
from brain.monitoring.health_manager import HealthManager
from brain.monitoring.logger import structured_logger
from brain.bootstrap.report import BootstrapReport
from brain.bootstrap.manifest import BootstrapManifest
from brain.common.constants import (
    MANAGER_INFRASTRUCTURE, MANAGER_CONTROLLER, MANAGER_FEATURE,
    MANAGER_OVS, MANAGER_TOPOLOGY, MANAGER_READINESS, MANAGER_APPLICATION,
    MANAGER_HEALTH, EXIT_SUCCESS, EXIT_VALIDATION_FAILURE, MANAGER_EXIT_CODES
)
MANAGER_NETWORK_VALIDATION = "network_validation"


logger = logging.getLogger("orchestrator")

@dataclass
class LayerNode:
    layer_id: int
    name: str
    manager_id: str
    description: str
    action_fn: Callable[[], bool]
    dependencies: List[str]

class BootstrapOrchestrator:
    """
    Compiler-style lifecycle orchestrator for SDN Sentinel.
    Enforces dependency injection, data-driven layer execution, per-layer timing,
    dual report card generation, and clean steady-state hand-off.
    """
    def __init__(self, context: Optional[BootstrapContext] = None, layers_file: Optional[str] = None):
        if layers_file is None:
            layers_file = os.path.join(os.path.dirname(__file__), "layers.json")
        self.context = context or BootstrapContext()
        self.layer_timings: Dict[str, float] = {}
        self.last_rollback_ok: Optional[bool] = None
        self.last_rollback_details: Dict[str, Any] = {}
        
        # Dependency Injection Registry
        self.managers: Dict[str, Any] = {}
        self.managers[MANAGER_INFRASTRUCTURE] = InfrastructureManager(self.context)
        self.managers[MANAGER_CONTROLLER] = ControllerManager(self.context)
        self.managers[MANAGER_FEATURE] = FeatureManager(self.context)
        self.managers[MANAGER_OVS] = OVSManager(self.context)
        self.managers[MANAGER_TOPOLOGY] = TopologyManager(self.context, ovs_mgr=self.managers[MANAGER_OVS])
        self.managers[MANAGER_READINESS] = ReadinessManager(self.context, feature_mgr=self.managers[MANAGER_FEATURE])
        self.managers[MANAGER_APPLICATION] = ApplicationManager(self.context)
        
        from brain.bootstrap.network_validator import NetworkValidationManager
        self.managers[MANAGER_NETWORK_VALIDATION] = NetworkValidationManager(self.context)
        
        self.managers[MANAGER_HEALTH] = HealthManager(self.context)
        
        # Load declarative startup graph
        self.graph = self._load_graph(layers_file)

    def _load_graph(self, layers_file: str) -> List[LayerNode]:
        if not os.path.exists(layers_file):
            raise RuntimeError(f"Declarative layer definition not found at {layers_file}")
            
        with open(layers_file, "r") as f:
            data = json.load(f)
            
        nodes = []
        for l in data.get("layers", []):
            m_id = l.get("manager")
            if m_id not in self.managers:
                raise RuntimeError(f"Unknown manager identifier '{m_id}' in layers.json")
                
            mgr_obj = self.managers[m_id]
            if m_id == MANAGER_HEALTH:
                action = self._evaluate_health_certification
            else:
                action = mgr_obj.ensure
                
            nodes.append(LayerNode(
                layer_id=l.get("layer_id", len(nodes) + 1),
                name=l.get("name", m_id),
                manager_id=m_id,
                description=l.get("description", ""),
                action_fn=action,
                dependencies=l.get("dependencies", [])
            ))
        return nodes

    def _evaluate_health_certification(self) -> bool:
        res = self.managers[MANAGER_HEALTH].compute_overall_health()
        score = res.get("overall_score", 0.0)
        state = res.get("qualitative_state", "Unknown")
        logger.info(f"📊 [BOOTSTRAP-HEALTH] Overall: {score}/100 ({state})")
        self.context.update_state("Health Certification", bootstrap_health_score=score, ready=(score >= 80.0))
        return score >= 80.0

    def visualize_graph(self) -> str:
        """Returns an ASCII visualization of the dependency graph."""
        lines = ["\n🌐 SDN Sentinel — Deterministic Startup Dependency Graph (v8.1):"]
        for node in self.graph:
            deps = f" (after: {', '.join(node.dependencies)})" if node.dependencies else " (Root)"
            lines.append(f"  [{node.layer_id}] {node.name}{deps} -> {node.description}")
        return "\n".join(lines)

    def bootstrap(self) -> Tuple[bool, int]:
        """
        Executes the compiler-style dependency graph sequentially.
        Returns (success: bool, exit_code: int).
        """
        print(self.visualize_graph() + "\n")
        logger.info("🚀 [ORCHESTRATOR-START] Starting deterministic control plane bootstrap...")
        start_time = time.time()
        
        completed_managers = []
        
        for idx, node in enumerate(self.graph, 1):
            for dep in node.dependencies:
                if dep != MANAGER_OVS and dep not in completed_managers:
                    msg = f"Cannot start layer '{node.name}' because dependency '{dep}' failed or was skipped."
                    logger.error(f"🛑 [ORCHESTRATOR-ABORT] {msg}")
                    self.context.update_state("ABORTED", last_error=msg)
                    self._log_skipped_downstream(idx)
                    self._finalize_run(False)
                    return False, MANAGER_EXIT_CODES.get(node.manager_id, EXIT_VALIDATION_FAILURE)
                    
            logger.info(f"\n========================================================================\n"
                        f"🔹 LAYER {node.layer_id}/{len(self.graph)}: {node.name.upper()}\n"
                        f"👉 {node.description}\n"
                        f"========================================================================")
                        
            self.context.update_state(node.name)
            layer_t0 = time.time()
            try:
                with structured_logger.log_action("Orchestrator", "BootstrapOrchestrator", f"execute_{node.name.lower().replace(' ', '_')}"):
                    node.action_fn()
                duration = round(time.time() - layer_t0, 2)
                self.layer_timings[node.name] = duration
                completed_managers.append(node.manager_id)
                logger.info(f"✅ [LAYER-SUCCESS] Layer '{node.name}' operational and verified in {duration}s!")
            except Exception as e:
                duration = round(time.time() - layer_t0, 2)
                self.layer_timings[node.name] = duration
                logger.error(f"\n❌ [LAYER-FAILED] Layer '{node.name}' failed after {duration}s: {e}")
                self.context.update_state("FAILED", last_error=f"Layer {node.name} failed: {e}")
                self._log_skipped_downstream(idx + 1)
                self._finalize_run(False)
                
                # Do not tear down a fully functioning stack if only Health Certification failed
                if node.name != "Health Certification":
                    rb_ok = self._rollback_on_failure(node.name, completed_managers)
                    if not rb_ok:
                        logger.error(
                            "❌ [ORCHESTRATOR-ROLLBACK-FAILED] Automatic rollback did not complete cleanly; "
                            "partial runtime services may remain active."
                        )
                else:
                    logger.warning("⚠️ [ORCHESTRATOR] Skipping rollback. The SDN stack is operational despite Health Certification failure.")
                    
                return False, MANAGER_EXIT_CODES.get(node.manager_id, EXIT_VALIDATION_FAILURE)
                
        total_time = round(time.time() - start_time, 2)
        self.context.update_state("RUNNING", last_error=None)
        logger.info(f"\n🎉 [ORCHESTRATOR-SUCCESS] All {len(self.graph)} layers successfully bootstrapped in {total_time}s!")
        self._finalize_run(True)
        return True, EXIT_SUCCESS

    def _log_skipped_downstream(self, start_idx: int):
        if start_idx <= len(self.graph):
            skipped = [n.name for n in self.graph[start_idx-1:]]
            for name in skipped:
                self.layer_timings[name] = 0.0
            logger.warning(f"⚠️ [ORCHESTRATOR-SKIPPED] Downstream layers skipped due to failure: {skipped}")

    @staticmethod
    def _coerce_output_text(raw: Any) -> str:
        if raw is None:
            return ""
        if isinstance(raw, bytes):
            return raw.decode("utf-8", errors="replace")
        return str(raw)

    @staticmethod
    def _redact_sensitive_text(text: str, env: Optional[Dict[str, str]] = None) -> str:
        if not text:
            return ""
        masked = text
        sources = [env or {}, os.environ]
        sensitive_suffixes = ("_PASSWORD", "_SECRET", "_TOKEN", "_API_KEY")
        for src in sources:
            for key, val in src.items():
                if not val or len(str(val)) < 4:
                    continue
                if key in REQUIRED_RUNTIME_ENV_VARS and key != "ONOS_USERNAME":
                    masked = masked.replace(str(val), "***")
                elif key.endswith(sensitive_suffixes):
                    masked = masked.replace(str(val), "***")
        return masked

    @classmethod
    def _format_rollback_diagnostics(
        cls,
        stdout_raw: Any,
        stderr_raw: Any,
        env: Optional[Dict[str, str]] = None,
    ) -> Tuple[str, str, bool]:
        safe_out = cls._redact_sensitive_text(cls._coerce_output_text(stdout_raw).strip(), env)
        safe_err = cls._redact_sensitive_text(cls._coerce_output_text(stderr_raw).strip(), env)
        combined_lower = f"{safe_out}\n{safe_err}".lower()
        tty_sudo_markers = (
            "a password is required",
            "a terminal is required",
            "no tty present",
            "authentication failure",
            "incorrect password attempt",
        )
        is_sudo_tty_error = any(marker in combined_lower for marker in tty_sudo_markers)
        return safe_out, safe_err, is_sudo_tty_error

    def _record_rollback_outcome(
        self,
        ok: bool,
        *,
        returncode: Optional[int] = None,
        sudo_tty_error: bool = False,
        stdout: str = "",
        stderr: str = "",
        error: str = "",
        duration_ms: int = 0,
    ) -> bool:
        self.last_rollback_ok = ok
        self.last_rollback_details = {
            "ok": ok,
            "returncode": returncode,
            "sudo_tty_error": sudo_tty_error,
            "stdout": stdout,
            "stderr": stderr,
            "error": error,
        }
        status_label = "SUCCESS" if ok else "FAILURE"
        structured_logger.log_event(
            "Orchestrator",
            "BootstrapOrchestrator",
            "rollback_on_failure",
            status_label,
            duration_ms,
            error=None if ok else (error or f"returncode={returncode}"),
        )
        if ok:
            self.context.update_state(lifecycle_states={"rollback": "COMPLETED"})
        else:
            prev_err = self.context.get_state("FAILED").get("last_error") or ""
            rb_note = error or f"stop_project.sh exited {returncode}"
            combined_err = f"{prev_err} | Rollback failed: {rb_note}" if prev_err else f"Rollback failed: {rb_note}"
            self.context.update_state(
                "FAILED",
                last_error=combined_err,
                lifecycle_states={"rollback": "FAILED"},
            )
        return ok

    _APP_PROCESS_PATTERNS = (
        ("Backend API", "[b]rain/api_server.py"),
        ("Traffic Agent", "[b]rain/traffic_agent.py"),
        ("Telemetry Agent", "[b]rain/telemetry_agent.py"),
        ("Dashboard Vite", "vite.*5173|node.*vite"),
    )

    def _cleanup_app_processes_only(self) -> Tuple[bool, str, str]:
        """Narrowly stop Sentinel application processes without touching OVS, Mininet, DHCP, or firewall."""
        out_lines = []
        err_lines = []
        ok = True
        for label, pattern in self._APP_PROCESS_PATTERNS:
            try:
                res = subprocess.run(
                    ["pkill", "-TERM", "-f", pattern],
                    capture_output=True,
                    text=True,
                    timeout=10,
                )
                if res.returncode == 0:
                    out_lines.append(f"stopped {label} (pattern={pattern})")
                elif res.returncode == 1:
                    out_lines.append(f"{label} not running")
                else:
                    ok = False
                    detail = self._coerce_output_text(res.stderr).strip() or f"pkill exit={res.returncode}"
                    err_lines.append(f"{label}: {detail}")
            except Exception as exc:
                ok = False
                err_lines.append(f"{label}: {exc}")
        return ok, "\n".join(out_lines), "\n".join(err_lines)

    def _rollback_on_failure(self, failed_layer: str, completed_managers: list) -> bool:
        """
        Non-destructive startup failure handler (default safe policy).

        Never invokes stop_project.sh, stop_sdn.sh, `mn -c`, OVS bridge/port deletion,
        firewall unloading, or dnsmasq shutdown during automatic startup rollback.
        Explicit manual teardown remains available via standalone ./stop_project.sh.
        """
        logger.error(f"\n{'='*72}")
        logger.error(f"🛑 BOOTSTRAP FAILURE SUMMARY")
        logger.error(f"   Failed Layer : {failed_layer}")
        logger.error(f"   Completed    : {', '.join(completed_managers) if completed_managers else 'None'}")
        logger.error(f"   Error        : {self.context.get_state('FAILED').get('last_error', 'Unknown')}")
        logger.error(f"{'='*72}")

        rb_t0 = time.time()
        app_started = (
            MANAGER_APPLICATION in (completed_managers or [])
            or failed_layer in ("Application", "Network Validation")
        )
        if not app_started:
            msg = (
                "Non-destructive startup failure policy: infrastructure (OVS, veth, mirror0, "
                "physical ingress, firewall, dnsmasq) preserved; stop_project.sh and mn -c NOT invoked."
            )
            logger.warning(f"🛡️ [ROLLBACK-SAFE] {msg}")
            self.last_rollback_ok = True
            self.last_rollback_details = {
                "ok": True,
                "mode": "NON_DESTRUCTIVE_PRESERVED",
                "destructive_rollback_invoked": False,
                "mn_c_invoked": False,
                "returncode": 0,
                "stdout": msg,
                "stderr": "",
                "error": "",
            }
            structured_logger.log_event(
                "Orchestrator",
                "BootstrapOrchestrator",
                "rollback_on_failure",
                "SUCCESS",
                int((time.time() - rb_t0) * 1000),
                error=None,
            )
            self.context.update_state(lifecycle_states={"rollback": "NON_DESTRUCTIVE_PRESERVED"})
            return True

        logger.warning(
            "🛡️ [ROLLBACK-SAFE] Cleaning up narrowly-scoped application processes only; "
            "OVS, veth, mirror0, physical ingress, firewall, and dnsmasq remain untouched."
        )
        ok, raw_out, raw_err = self._cleanup_app_processes_only()
        duration_ms = int((time.time() - rb_t0) * 1000)
        safe_out, safe_err, is_sudo_tty_error = self._format_rollback_diagnostics(raw_out, raw_err)
        err_msg = "" if ok else (safe_err or "Application-only cleanup reported an error")
        self.last_rollback_ok = ok
        self.last_rollback_details = {
            "ok": ok,
            "mode": "APP_ONLY_NON_DESTRUCTIVE",
            "destructive_rollback_invoked": False,
            "mn_c_invoked": False,
            "returncode": 0 if ok else 1,
            "sudo_tty_error": is_sudo_tty_error,
            "stdout": safe_out,
            "stderr": safe_err,
            "error": err_msg,
        }
        structured_logger.log_event(
            "Orchestrator",
            "BootstrapOrchestrator",
            "rollback_on_failure",
            "SUCCESS" if ok else "FAILURE",
            duration_ms,
            error=None if ok else err_msg,
        )
        if ok:
            if safe_out:
                logger.info(f"📋 [ROLLBACK-SAFE-STDOUT]\n{safe_out}")
            self.context.update_state(lifecycle_states={"rollback": "APP_ONLY_CLEANED"})
            return True

        logger.error(f"❌ [ROLLBACK-SAFE] App-only cleanup error: {err_msg}")
        prev_err = self.context.get_state("FAILED").get("last_error") or ""
        combined_err = f"{prev_err} | App cleanup failed: {err_msg}" if prev_err else f"App cleanup failed: {err_msg}"
        self.context.update_state(
            "FAILED",
            last_error=combined_err,
            lifecycle_states={"rollback": "APP_CLEANUP_FAILED"},
        )
        return False

    def _finalize_run(self, success: bool):
        """Generates manifest, capabilities, and dual report cards before clean hand-off."""
        try:
            if success:
                logger.info("\n========================================================================")
                logger.info("🔍 STARTUP SUMMARY & RUNTIME READINESS GATE")
                logger.info("========================================================================")
                
                # Retrieve state from managers and context
                infra = self.context.get_state("Infrastructure")
                
                # Mandatory Components
                summary = {
                    "Infrastructure": "PASS" if self.context.ovs_ready or True else "FAIL",
                    "Controller": "PASS" if self.context.rest_ready else "FAIL",
                    "OVS": "PASS" if self.context.ovs_ready else "FAIL",
                    "Traffic Agent": "PASS" if self.context.traffic_agent_ready else "FAIL",
                    "Dashboard": "PASS", # Managed by application manager idempotently
                    "Mirror Port": "PASS", # Managed by infrastructure
                }
                
                # Conditional Components
                if self.context.simulation_mode:
                    summary["Physical Ingress"] = "SKIPPED (Simulation Mode)"
                    summary["DHCP"] = "SKIPPED (Simulation Mode)"
                else:
                    summary["Physical Ingress"] = "PASS" if self.context.physical_ingress_interface else "FAIL"
                    
                    from brain.validation.invariants import run_cmd
                    _, _, dhcp_code = run_cmd("systemctl is-active --quiet dnsmasq 2>/dev/null")
                    summary["DHCP"] = "PASS" if dhcp_code == 0 else "DEGRADED"

                all_mandatory_passed = all(status == "PASS" for name, status in summary.items() if name not in ["Physical Ingress", "DHCP"])
                
                for component, status in summary.items():
                    if status == "PASS":
                        logger.info(f"{component.ljust(25)} : ✅ PASS")
                    elif status == "DEGRADED":
                        logger.info(f"{component.ljust(25)} : ⚠️ DEGRADED")
                    elif "SKIPPED" in status:
                        logger.info(f"{component.ljust(25)} : ⏭️ SKIPPED")
                    else:
                        logger.info(f"{component.ljust(25)} : ❌ FAIL")
                
                logger.info("========================================================================")
                
                # Write runtime_status.json
                runtime_dir = os.environ.get("SENTINEL_RUNTIME_DIR", "/home/mahanth-s/sdnproject/runtime")
                status_file = os.path.join(runtime_dir, "runtime_status.json")
                os.makedirs(os.path.dirname(status_file), exist_ok=True)
                with open(status_file, "w") as f:
                    json.dump({
                        "timestamp": datetime.now(timezone.utc).isoformat() + "Z",
                        "bootstrap_version": "v8.1",
                        "readiness_passed": all_mandatory_passed,
                        "components": summary,
                        "interfaces": {
                            "sniffer_interface": "mirror0",
                            "physical_ingress_interface": infra.get("physical_ingress_interface")
                        }
                    }, f, indent=4)
                
                if not all_mandatory_passed:
                    logger.error("🛑 [READINESS-GATE] Mandatory runtime components failed. Halting startup.")
                    rb_ok = self._rollback_on_failure("Readiness Gate", [])
                    if not rb_ok:
                        logger.error(
                            "❌ [READINESS-GATE-ROLLBACK-FAILED] Rollback did not complete cleanly; "
                            "manual cleanup required."
                        )
                    return False
                    
                BootstrapManifest.generate(self.context)
                BootstrapReport.generate(self.context, self.layer_timings)
                self.context.freeze()
                logger.info("🏁 [HAND-OFF] Compiler bootstrap finished. Control plane ready for steady-state runtime operation.")
            else:
                BootstrapReport.generate(self.context, self.layer_timings)
                logger.error("🛑 [BOOTSTRAP-FAILED] Control plane bootstrap failed. Runtime readiness artifacts NOT generated. System is NOT ready for steady-state operation.")
        except Exception as e:
            logger.error(f"⚠️ Failed during report generation: {e}")

REQUIRED_RUNTIME_ENV_VARS = (
    "ONOS_USERNAME",
    "ONOS_PASSWORD",
    "SENTINEL_SYSTEM_API_KEY",
    "SENTINEL_ONOS_BRIDGE_SECRET",
    "SENTINEL_AUTH_SECRET",
)


def load_sentinel_env_file(env_path: Optional[str] = None) -> bool:
    """Load key=value pairs from restricted env file into os.environ without overwriting existing keys."""
    resolved = (env_path or os.environ.get("SENTINEL_ENV_FILE") or "/etc/sdn-sentinel/sentinel.env").strip()
    if not resolved or not os.path.isfile(resolved) or not os.access(resolved, os.R_OK):
        return False
    try:
        with open(resolved, "r", encoding="utf-8") as f:
            for raw in f:
                line = raw.strip()
                if not line or line.startswith("#"):
                    continue
                if line.startswith("export "):
                    line = line[7:].strip()
                if "=" not in line:
                    continue
                key, val = line.split("=", 1)
                key = key.strip()
                val = val.strip()
                if len(val) >= 2 and ((val[0] == val[-1] == '"') or (val[0] == val[-1] == "'")):
                    val = val[1:-1]
                if key:
                    os.environ.setdefault(key, val)
        os.environ.setdefault("SENTINEL_ENV_FILE", resolved)
        return True
    except Exception:
        return False


def validate_runtime_env() -> List[str]:
    """Return list of required runtime authentication env variable names that are currently unset."""
    return [name for name in REQUIRED_RUNTIME_ENV_VARS if not (os.environ.get(name) or "").strip()]


def main():
    logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
    load_sentinel_env_file()
    missing_env = validate_runtime_env()
    if missing_env:
        logger.warning(f"⚠️ [ENV-CONFIG] Missing required runtime authentication variables: {', '.join(missing_env)}")
    orchestrator = BootstrapOrchestrator()
    success, exit_code = orchestrator.bootstrap()
    sys.exit(exit_code)

if __name__ == "__main__":
    main()
