#!/usr/bin/env python3
"""
SDN Sentinel — Idempotent Application Bootstrap Manager (Phase 6 / v8.1)
Responsibility: Manages Layer 6 (Application) — Backend API Server (/ready check),
                Python Traffic Agent, and React Dashboard UI dev server.
Inputs: BootstrapContext and environment configuration.
Outputs: Boolean readiness assertions and structured status dictionaries.
Dependencies: readiness (Layer 5).
Side effects: Spawns background Python and Node.js processes and opens network ports.
Recovery strategy: Delegates process termination and restart to RecoveryManager.
"""

import os
import shlex
import time
import socket
import requests
import subprocess
import logging
from typing import Tuple, Optional, List, Dict, Any
from brain.bootstrap.context import BootstrapContext
from brain.bootstrap.retry import RetryPolicy, FatalError
from brain.monitoring.logger import structured_logger
from brain.common.constants import (
    MANAGER_APPLICATION, MANAGER_READINESS, STATE_UNINITIALIZED,
    STATE_VERIFYING, STATE_ENSURING, STATE_READY, STATE_FAILED
)
from brain.bootstrap.base_manager import BaseManager

logger = logging.getLogger(__name__)

def _load_env_file_for_backend() -> str:
    env_path = (os.environ.get("SENTINEL_ENV_FILE") or "/etc/sdn-sentinel/sentinel.env").strip()
    if env_path and os.path.isfile(env_path) and os.access(env_path, os.R_OK):
        try:
            with open(env_path, "r", encoding="utf-8") as f:
                for raw in f:
                    line = raw.strip()
                    if not line or line.startswith("#"):
                        continue
                    if line.startswith("export "):
                        line = line[7:].strip()
                    if "=" not in line:
                        continue
                    key, val = line.split("=", 1)
                    key, val = key.strip(), val.strip()
                    if len(val) >= 2 and ((val[0] == val[-1] == '"') or (val[0] == val[-1] == "'")):
                        val = val[1:-1]
                    if key:
                        os.environ.setdefault(key, val)
        except Exception:
            pass
    return env_path


def run_cmd(cmd: str, timeout: int = 10) -> Tuple[str, str, int]:
    try:
        res = subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=timeout)
        return res.stdout.strip(), res.stderr.strip(), res.returncode
    except Exception as e:
        return "", str(e), -1

class ApplicationManager(BaseManager):
    """
    Idempotent manager for Layer 6: Backend API Server, Traffic Agent, and Dashboard UI.
    """
    def __init__(self, context: Optional[BootstrapContext] = None):
        super().__init__(MANAGER_APPLICATION, context)
        self.retry = RetryPolicy(attempts=20, delay=2.0, max_delay=3.0, exponential=False)
        self.fast_retry = RetryPolicy(attempts=5, delay=1.0, max_delay=2.0, exponential=False)

    def dependencies(self) -> List[str]:
        return [MANAGER_READINESS]

    def _cleanup_port(self, port: int, name: str):
        """Helper to cleanly free an occupied port if process is unresponsive."""
        out, _, c = run_cmd(f"lsof -t -iTCP:{port} -sTCP:LISTEN 2>/dev/null")
        if c == 0 and out.strip():
            logger.warning(f"🧹 Port {port} occupied by {name} (PIDs: {out.strip()}). Terminating...")
            run_cmd(f"kill {out.strip().replace(chr(10), ' ')} 2>/dev/null || true")
            time.sleep(1)
            out_check, _, c_check = run_cmd(f"lsof -t -iTCP:{port} -sTCP:LISTEN 2>/dev/null")
            if c_check == 0 and out_check.strip():
                run_cmd(f"kill -9 {out_check.strip().replace(chr(10), ' ')} 2>/dev/null || true")
                time.sleep(1)

    def ensure_backend_api(self) -> bool:
        """Idempotently ensures Backend API server is operational and reporting /ready."""
        def _check():
            try:
                resp = requests.get("http://127.0.0.1:5000/ready", timeout=2)
                if resp.status_code == 200:
                    try:
                        if resp.json().get("network_state") == "READY":
                            return True
                    except Exception:
                        pass
            except Exception:
                pass
                
            out, _, c = run_cmd("pgrep -f '[b]rain/api_server.py' 2>/dev/null")
            if c == 0:
                logger.warning("⚠️ Backend process found but not responding to /ready. Restarting...")
                self._cleanup_port(5000, "Backend API")
                run_cmd("pkill -f 'brain/api_server.py' 2>/dev/null || true")
                time.sleep(1)
            else:
                self._cleanup_port(5000, "Backend API")
                
            logger.info("🚀 Launching Backend API Server...")
            env_path = _load_env_file_for_backend()
            missing = [v for v in ("ONOS_USERNAME", "ONOS_PASSWORD") if not (os.environ.get(v) or "").strip()]
            if missing:
                logger.warning(f"⚠️ [APP-BOOTSTRAP] Missing ONOS credentials in environment ({', '.join(missing)}); api_server will remain fail-closed until provisioned.")
            os.makedirs("logs", exist_ok=True)
            env_arg = f"SENTINEL_ENV_FILE={shlex.quote(env_path)} " if env_path else ""
            cmd = f"setsid env PYTHONPATH=. {env_arg}./venv/bin/python3 -u brain/api_server.py > logs/backend.log 2>&1 < /dev/null &"
            run_cmd(cmd)
            time.sleep(3)
            
            for _ in range(30):
                try:
                    resp = requests.get("http://127.0.0.1:5000/ready", timeout=2)
                    if resp.status_code == 200:
                        try:
                            if resp.json().get("network_state") == "READY":
                                return True
                        except Exception:
                            pass
                    time.sleep(2)
                except Exception:
                    time.sleep(2)
            return False
            
        return self.retry.execute(_check, action_name="Ensure Backend API Server")

    def ensure_traffic_agent(self) -> bool:
        """Idempotently ensures the Python Traffic Agent is running with telemetry persistence."""
        def _check():
            pid_ok = False
            if os.path.exists("/tmp/sdn_agent.pid") and os.path.exists("/tmp/sdn_agent_stats.json"):
                try:
                    with open("/tmp/sdn_agent.pid") as f:
                        pid = int(f.read().strip())
                    os.kill(pid, 0)
                    pid_ok = True
                except Exception:
                    pid_ok = False
            
            if pid_ok:
                return True
                
            logger.warning("⚠️ Traffic Agent missing PID/stats file or not running. Relaunching...")
            run_cmd("sudo -n pkill -f 'brain/traffic_agent.py' 2>/dev/null || true")
            run_cmd("sudo -n rm -f /tmp/sdn_agent.pid /tmp/sdn_agent_stats.json 2>/dev/null || true")
            time.sleep(1)
            
            logger.info("🚀 Launching Traffic Agent...")
            os.makedirs("logs", exist_ok=True)
            env_path = (os.environ.get("SENTINEL_ENV_FILE") or "/etc/sdn-sentinel/sentinel.env").strip()
            env_arg = f"SENTINEL_ENV_FILE={shlex.quote(env_path)} " if env_path else ""
            cmd = f"sudo -n bash -c 'nohup env PYTHONPATH=. {env_arg}./venv/bin/python3 -u brain/traffic_agent.py > logs/agent.log 2>&1 &' < /dev/null"
            run_cmd(cmd)
            time.sleep(3)
            
            # Robust verification
            out_verify, _, c_verify = run_cmd("pgrep -f '[b]rain/traffic_agent.py' 2>/dev/null")
            if c_verify != 0 or not out_verify.strip():
                logger.error("❌ Traffic Agent process died immediately after launch.")
                return False
                
            if not os.path.exists("/tmp/sdn_agent.pid") or not os.path.exists("/tmp/sdn_agent_stats.json"):
                logger.error("❌ Traffic Agent failed to create PID or stats file.")
                return False
                
            out_err, _, _ = run_cmd("grep -i 'error\\|exception\\|traceback' logs/agent.log | grep -vi 'connection refused\\|newconnectionerror\\|read timed out' | tail -n 5")
            if out_err.strip():
                logger.error(f"❌ Traffic Agent logged errors during startup:\n{out_err.strip()}")
                return False
                
            return True
            
        return self.fast_retry.execute(_check, action_name="Ensure Traffic Agent")

    def ensure_python_telemetry_agent(self) -> bool:
        """Idempotent check and start for Python Telemetry Agent."""
        def _check():
            pid_ok = False
            if os.path.exists("/tmp/telemetry_agent.pid"):
                try:
                    with open("/tmp/telemetry_agent.pid") as f:
                        pid = int(f.read().strip())
                    os.kill(pid, 0)
                    pid_ok = True
                except Exception:
                    pid_ok = False
            
            if pid_ok:
                return True
                
            logger.warning("⚠️ Python Telemetry Agent missing PID file or not running. Relaunching...")
            # Graceful shutdown of any existing processes to preserve queues
            run_cmd("sudo -n pkill -SIGTERM -f 'brain/telemetry_agent.py' 2>/dev/null || true")
            time.sleep(1.5)
            # Hard kill any stubborn processes
            run_cmd("sudo -n pkill -SIGKILL -f 'brain/telemetry_agent.py' 2>/dev/null || true")
            run_cmd("sudo -n rm -f /tmp/telemetry_agent.pid 2>/dev/null || true")
            
            # Read configuration for interface
            import json
            try:
                with open("config.json", "r") as f:
                    config = json.load(f)
                iface = config.get("physical_ingress_interface", "enx00e04c3a1890")
            except Exception:
                iface = "enx00e04c3a1890"
                
            bpf = "not port 8181"
            onos_url = "http://localhost:8181"
            
            logger.info(f"🚀 Launching Python Telemetry Agent on {iface}...")
            os.makedirs("logs", exist_ok=True)
            env_path = (os.environ.get("SENTINEL_ENV_FILE") or "/etc/sdn-sentinel/sentinel.env").strip()
            env_arg = f"SENTINEL_ENV_FILE={shlex.quote(env_path)} " if env_path else ""
            cmd = f"sudo -n bash -c 'nohup env PYTHONPATH=. {env_arg}./venv/bin/python3 -u brain/telemetry_agent.py --interface {iface} --bpf \"{bpf}\" --onos-url {onos_url} > logs/telemetry_agent.log 2>&1 & echo $! > /tmp/telemetry_agent.pid' < /dev/null"
            run_cmd(cmd)
            time.sleep(3)
            
            out_verify, _, c_verify = run_cmd("pgrep -f '[b]rain/telemetry_agent.py' 2>/dev/null")
            if c_verify != 0 or not out_verify.strip():
                return False
            return True
            
        return self.fast_retry.execute(_check, action_name="Ensure Python Telemetry Agent")

    def ensure_dashboard(self) -> bool:
        """Idempotently ensures React Dashboard dev server is listening on port 5173."""
        def _check():
            try:
                with socket.create_connection(("127.0.0.1", 5173), timeout=2):
                    return True
            except Exception:
                pass
                
            logger.info("🚀 Launching React Dashboard UI...")
            self._cleanup_port(5173, "React Dashboard")
            os.makedirs("logs", exist_ok=True)
            cmd = "cd dashboard && setsid npm run dev > ../logs/dashboard.log 2>&1 < /dev/null &"
            run_cmd(cmd)
            time.sleep(3)
            
            for _ in range(10):
                try:
                    with socket.create_connection(("127.0.0.1", 5173), timeout=2):
                        return True
                except Exception:
                    time.sleep(2)
            return False
            
        return self.fast_retry.execute(_check, action_name="Ensure React Dashboard")

    def ensure(self) -> bool:
        """Executes full application stack bootstrap idempotently."""
        self.update_lifecycle_state(STATE_ENSURING)
        self.context.update_state("Backend", last_error=None)
        try:
            with structured_logger.log_action("Backend", "ApplicationManager", "ensure_backend_api"):
                self.ensure_backend_api()
                self.context.update_state("Backend", backend_ready=True)

            # Re-install NORMAL forwarding baseline AFTER ONOS readiness gate and backend startup.
            # ONOS performs flow-table reconciliation during startup and purges any flow not installed
            # via its own REST API.  This second call guarantees the baseline flow survives that
            # reconciliation.  The first call (OVSManager, Layer 4) covers the pre-readiness window;
            # this call covers the post-readiness window.
            with structured_logger.log_action("Topology", "ApplicationManager", "ensure_forwarding_baseline"):
                try:
                    from brain.bootstrap.ovs_manager import OVSManager
                    _ovs = OVSManager(self.context)
                    _ovs.ensure_forwarding_baseline("s1")
                except Exception as _e:
                    logger.warning(f"⚠️ [POST-READY-BASELINE] Could not re-confirm forwarding baseline: {_e}")

            self.context.update_state("Traffic Agent", last_error=None)
            with structured_logger.log_action("Traffic Agent", "ApplicationManager", "ensure_traffic_agent"):
                self.ensure_traffic_agent()
                self.context.update_state("Traffic Agent", traffic_agent_ready=True)
                
            self.context.update_state("Python Telemetry Agent", last_error=None)
            with structured_logger.log_action("Python Telemetry Agent", "ApplicationManager", "ensure_python_telemetry_agent"):
                self.ensure_python_telemetry_agent()
                
            self.context.update_state("Dashboard", last_error=None)
            with structured_logger.log_action("Dashboard", "ApplicationManager", "ensure_dashboard"):
                self.ensure_dashboard()
                self.context.update_state("Dashboard", dashboard_ready=True)
                
            self.update_lifecycle_state(STATE_READY)
            return True
        except Exception as e:
            self.context.update_state("Application", last_error=str(e))
            self.update_lifecycle_state(STATE_FAILED, error=str(e))
            logger.error(f"❌ [APPLICATION-FAIL] Application stack bootstrap failed: {e}")
            raise

    def verify(self) -> bool:
        """Non-mutating verification check of application services."""
        self.update_lifecycle_state(STATE_VERIFYING)
        api_ok = False
        try:
            resp = requests.get("http://127.0.0.1:5000/ready", timeout=2)
            api_ok = (resp.status_code == 200)
        except Exception:
            pass
            
        out_ta, _, c_ta = run_cmd("pgrep -f '[b]rain/traffic_agent.py' 2>/dev/null")
        ta_ok = (c_ta == 0 and bool(out_ta.strip()))
        
        out_telemetry, _, c_telemetry = run_cmd("pgrep -f '[b]rain/telemetry_agent.py' 2>/dev/null")
        telemetry_ok = (c_telemetry == 0 and bool(out_telemetry.strip()))
        
        dash_ok = False
        try:
            with socket.create_connection(("127.0.0.1", 5173), timeout=1):
                dash_ok = True
        except Exception:
            pass
            
        success = (api_ok and ta_ok and telemetry_ok and dash_ok)
        self.update_lifecycle_state(STATE_READY if success else STATE_FAILED)
        return success

    def repair(self) -> bool:
        """Delegates repair execution to centralized RecoveryManager."""
        from brain.recovery.recovery_manager import RecoveryManager
        return RecoveryManager(self.context).repair_target(MANAGER_APPLICATION, "all")

    def status(self) -> Dict[str, Any]:
        """Returns structured application status dictionary."""
        api_ok = False
        try:
            resp = requests.get("http://127.0.0.1:5000/ready", timeout=1)
            api_ok = (resp.status_code == 200)
        except Exception:
            pass
            
        out_ta, _, c_ta = run_cmd("pgrep -f '[b]rain/traffic_agent.py' 2>/dev/null")
        ta_ok = (c_ta == 0 and bool(out_ta.strip()))
        
        out_telemetry, _, c_telemetry = run_cmd("pgrep -f '[b]rain/telemetry_agent.py' 2>/dev/null")
        telemetry_ok = (c_telemetry == 0 and bool(out_telemetry.strip()))
        
        dash_ok = False
        try:
            with socket.create_connection(("127.0.0.1", 5173), timeout=1):
                dash_ok = True
        except Exception:
            pass
            
        return {
            "name": MANAGER_APPLICATION,
            "state": self.context.lifecycle_states.get(MANAGER_APPLICATION, STATE_UNINITIALIZED),
            "backend_ready": api_ok,
            "traffic_agent_ready": ta_ok,
            "telemetry_agent_ready": telemetry_ok,
            "dashboard_ready": dash_ok,
        }

if __name__ == "__main__":
    import sys
    logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
    mgr = ApplicationManager()
    try:
        success = mgr.ensure()
        sys.exit(0 if success else 60)
    except Exception as e:
        logger.error(f"Fatal error during application bootstrap: {e}")
        sys.exit(60)
