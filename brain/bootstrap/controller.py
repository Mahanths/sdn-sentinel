#!/usr/bin/env python3
"""
SDN Sentinel — Idempotent Controller Bootstrap Manager (Phase 6 / v8.1)
Responsibility: Manages Layer 2 (Controller) — ONOS Docker container lifecycle, JVM heap
                flags assertion (-Xms1g -Xmx3g), REST API accessibility, Karaf OSGi console
                responsiveness, and OpenFlow port 6653 listening.
Inputs: BootstrapContext and environment configuration.
Outputs: Boolean readiness assertions and structured status dictionaries.
Dependencies: infrastructure (Layer 1).
Side effects: Starts/recreates ONOS Docker container and opens network sockets.
Recovery strategy: Delegates container recreation and service restarts to RecoveryManager.
"""

import os
import json
import shlex
import socket
import subprocess
import tempfile
import requests
import logging
from typing import Callable, Tuple, Optional, List, Dict, Any, Sequence, Union
from brain.bootstrap.context import BootstrapContext
from brain.bootstrap.retry import (
    RetryPolicy, FatalError, VerificationError, AuthenticationError,
    CommandExecutionError, BinaryMissingError
)
from brain.monitoring.logger import structured_logger
from brain.common.constants import (
    MANAGER_CONTROLLER, MANAGER_INFRASTRUCTURE, STATE_UNINITIALIZED,
    STATE_VERIFYING, STATE_ENSURING, STATE_READY, STATE_FAILED
)
from brain.bootstrap.base_manager import BaseManager

logger = logging.getLogger(__name__)

_CACHED_CLIENT_PATH: Optional[str] = None

ONOS_ALLOWED_ENV_VARS = (
    "ONOS_USERNAME",
    "ONOS_PASSWORD",
    "SENTINEL_SYSTEM_API_KEY",
    "SENTINEL_ONOS_BRIDGE_SECRET",
)


def _parse_env_file_allowlist(path: str) -> Tuple[Dict[str, str], bool]:
    """Read key=value pairs from env file; return (allowed_map, has_disallowed_keys)."""
    allowed: Dict[str, str] = {}
    has_disallowed = False
    try:
        with open(path, "r", encoding="utf-8") as f:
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
                if not key:
                    continue
                if key in ONOS_ALLOWED_ENV_VARS:
                    if val:
                        allowed[key] = val
                else:
                    has_disallowed = True
    except Exception:
        return {}, True
    return allowed, has_disallowed


def _prepare_onos_env_file() -> Tuple[Optional[str], bool]:
    """Return (env_file_path, is_temporary) containing ONLY ONOS-allowlisted env vars."""
    onos_env = (os.environ.get("SENTINEL_ONOS_ENV_FILE") or "/etc/sdn-sentinel/onos.env").strip()
    if onos_env and os.path.isfile(onos_env):
        allowed_from_file, has_disallowed = _parse_env_file_allowlist(onos_env)
        if not has_disallowed and allowed_from_file:
            return onos_env, False
        merged = dict(allowed_from_file)
    else:
        merged = {}

    for key in ONOS_ALLOWED_ENV_VARS:
        val = (os.environ.get(key) or "").strip()
        if val and key not in merged:
            merged[key] = val

    if not merged:
        return None, False

    fd, tmp_path = tempfile.mkstemp(prefix="sentinel_onos_env_", suffix=".env")
    try:
        os.chmod(tmp_path, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as tf:
            for key in ONOS_ALLOWED_ENV_VARS:
                if key in merged:
                    tf.write(f"{key}={merged[key]}\n")
        return tmp_path, True
    except Exception:
        try:
            os.unlink(tmp_path)
        except Exception:
            pass
        return None, False


def _get_onos_auth() -> Optional[Tuple[str, str]]:
    user = (os.environ.get("ONOS_USERNAME") or "").strip()
    pw = (os.environ.get("ONOS_PASSWORD") or "").strip()
    return (user, pw) if (user and pw) else None

def _redact_secret(text: str, secret: str) -> str:
    """Replace any occurrence of a sensitive credential before logging or returning diagnostics."""
    if not text or not secret:
        return text
    return text.replace(secret, "***")


def run_cmd(
    cmd: Union[str, Sequence[str]],
    timeout: int = 15,
    input_text: Optional[str] = None,
) -> Tuple[str, str, int]:
    """Execute a shell string or argument list with optional stdin payload."""
    try:
        use_shell = isinstance(cmd, str)
        res = subprocess.run(
            cmd,
            shell=use_shell,
            input=input_text,
            capture_output=True,
            text=True,
            timeout=timeout,
        )
        return res.stdout.strip(), res.stderr.strip(), res.returncode
    except Exception as e:
        return "", str(e), -1


def build_karaf_batch_command(
    command: str,
    user: str,
    pw: str,
    client_path: str,
    container: str = "onos",
) -> Tuple[List[str], str]:
    """
    Build `docker exec -i` + Karaf batch-mode (`-b`) argv and stdin payload.
    Passing the command over stdin with `-i` keeps System.in open until Karaf
    client reads the command, preventing Main$2 from closing ChannelExec on EOF.
    """
    argv = [
        "docker", "exec", "-i", container, client_path,
        "-b", "-u", user, "-p", pw,
    ]
    stdin_payload = f"{command.rstrip()}\n"
    return argv, stdin_payload


def validate_karaf_result(
    out: str,
    err: str,
    code: int,
    expected_output: Optional[str] = None,
    allow_empty: bool = False,
    secret: str = "",
) -> Tuple[bool, str]:
    """Validate Karaf batch execution output and exit code without masking EOF/Closed failures."""
    safe_out = _redact_secret(out or "", secret)
    safe_err = _redact_secret(err or "", secret)
    combined_lower = f"{safe_out}\n{safe_err}".lower()

    if code == 127:
        return False, f"Exit code 127: Karaf client binary missing in ONOS container. STDERR: {safe_err}"
    if "authentication failed" in combined_lower or "permission denied" in combined_lower:
        return False, f"Karaf authentication failed: {safe_err or safe_out}"
    if (
        safe_out.strip().lower() == "closed"
        or safe_err.strip().lower() == "closed"
        or "sshexception: closed" in combined_lower
    ):
        return (
            False,
            f"Karaf SSH channel closed prematurely before execution (output={safe_out or safe_err!r}, exit={code})",
        )
    if code != 0:
        return False, f"Karaf command failed with exit code {code}: {safe_err or safe_out or 'no output'}"
    if not allow_empty and not safe_out.strip():
        return False, "Karaf command returned empty output"
    if expected_output is not None:
        lines = [ln.strip() for ln in safe_out.splitlines() if ln.strip()]
        if not lines or lines[-1] != expected_output:
            return False, f"Unexpected Karaf output {safe_out!r}; expected {expected_output!r}"
    return True, safe_out


def execute_karaf_command(
    command: str,
    user: str,
    pw: str,
    container: str = "onos",
    context: Optional[Any] = None,
    timeout: int = 15,
    runner: Optional[Callable[..., Tuple[str, str, int]]] = None,
    client_path: Optional[str] = None,
) -> Tuple[str, str, int]:
    """Execute a Karaf command via `docker exec -i ... client -b` with stdin input."""
    resolved_client = client_path or locate_karaf_client(container, context)
    argv, stdin_payload = build_karaf_batch_command(
        command=command,
        user=user,
        pw=pw,
        client_path=resolved_client,
        container=container,
    )
    exec_fn = runner or run_cmd
    return exec_fn(argv, timeout=timeout, input_text=stdin_payload)

def locate_karaf_client(container: str = "onos", context: Optional[Any] = None) -> str:
    """
    Dynamically discovers and caches the Karaf OSGi client executable path
    inside the ONOS container. Never assumes a fixed filesystem layout.
    """
    global _CACHED_CLIENT_PATH
    if _CACHED_CLIENT_PATH:
        if context and hasattr(context, "client_path"):
            context.client_path = _CACHED_CLIENT_PATH
        return _CACHED_CLIENT_PATH
        
    try:
        runtime_dir = os.environ.get("SENTINEL_RUNTIME_DIR", "runtime")
        cap_file = os.path.join(runtime_dir, "capabilities.json")
        if os.path.exists(cap_file):
            with open(cap_file, "r") as f:
                data = json.load(f)
                client_path = data.get("onos", {}).get("client_path")
                if client_path:
                    _CACHED_CLIENT_PATH = client_path
                    if context and hasattr(context, "client_path"):
                        context.client_path = client_path
                    return client_path
    except Exception:
        pass

    cmd = f"docker exec {container} sh -c 'command -v client || command -v onos || ls /root/onos/bin/client 2>/dev/null || ls /opt/onos/bin/client 2>/dev/null || find / -type f -name client 2>/dev/null | head -1'"
    out, err, code = run_cmd(cmd, timeout=10)
    path = out.strip()
    if code == 0 and path:
        _CACHED_CLIENT_PATH = path
        if context and hasattr(context, "client_path"):
            context.client_path = path
        return path
        
    fallback = "bin/client"
    _CACHED_CLIENT_PATH = fallback
    if context and hasattr(context, "client_path"):
        context.client_path = fallback
    return fallback

class ControllerManager(BaseManager):
    """
    Idempotent manager for Layer 2 (Controller): ONOS Docker container, REST API, Karaf console, and TCP 6653.
    Invariance: Every method is strictly idempotent and safe for repeated sequential execution.
    """
    def __init__(self, context: Optional[BootstrapContext] = None):
        super().__init__(MANAGER_CONTROLLER, context)
        self.retry = RetryPolicy(attempts=20, delay=2.0, max_delay=3.0, exponential=False)
        self.fast_retry = RetryPolicy(attempts=5, delay=1.0, max_delay=2.0, exponential=False)
        self.karaf_retry = RetryPolicy(attempts=3, delay=2.0, max_delay=3.0, exponential=False)

    def dependencies(self) -> List[str]:
        return [MANAGER_INFRASTRUCTURE]

    def ensure_onos_container(self) -> bool:
        """Idempotent check/creation of ONOS container with asserted JVM flags."""
        def _check():
            out, err, code = run_cmd("docker inspect -f '{{.State.Running}}' onos 2>/dev/null")
            if code == 0 and out.lower() == "true":
                env_out, _, _ = run_cmd(
                    "docker inspect --format '{{range .Config.Env}}{{println .}}{{end}}' onos | grep -E '^(JAVA_OPTS|ONOS_OPTS)='"
                )
                if "Xmx3g" not in env_out and "Xmx4g" not in env_out:
                    logger.warning("⚠️ ONOS running without -Xmx3g flag! Recreating container...")
                    run_cmd("docker rm -f onos 2>/dev/null")
                else:
                    return True
            elif code == 0:
                logger.info("🐳 Starting stopped ONOS container...")
                run_cmd("docker start onos")
                return True

            logger.info("🐳 Creating and running ONOS container with 3GB heap...")
            env_file, is_temp_env = _prepare_onos_env_file()
            try:
                env_file_flag = f"--env-file {shlex.quote(env_file)} " if env_file else ""
                cmd = (
                    "docker run -d --name onos --restart unless-stopped "
                    "--memory=3.5g --cpus=2 "
                    f"{env_file_flag}"
                    "-e JAVA_OPTS='-Xms1g -Xmx3g' -e ONOS_OPTS='-Xms1g -Xmx3g' "
                    "-p 6653:6653 -p 8181:8181 -p 8101:8101 "
                    "onosproject/onos:2.7-latest"
                )
                out_run, err_run, code_run = run_cmd(cmd)
                if code_run != 0:
                    raise RuntimeError(f"Failed to launch ONOS container: {err_run}")
                return True
            finally:
                if is_temp_env and env_file and os.path.exists(env_file):
                    try:
                        os.unlink(env_file)
                    except Exception:
                        pass
            
        return self.fast_retry.execute(_check, action_name="Ensure ONOS Container")

    def ensure_rest_api(self) -> bool:
        """Idempotent check waiting for ONOS REST API to become responsive."""
        auth = _get_onos_auth()
        if not auth:
            raise AuthenticationError("ONOS_CREDENTIALS_NOT_CONFIGURED: Set ONOS_USERNAME and ONOS_PASSWORD environment variables.")

        def _check():
            try:
                resp = requests.get("http://127.0.0.1:8181/onos/v1/applications", auth=auth, timeout=3)
                if resp.status_code == 200:
                    return True
            except Exception:
                pass
            return False
            
        return self.retry.execute(_check, action_name="Ensure ONOS REST API")

    def ensure_karaf_console(self) -> bool:
        """Idempotent check verifying Karaf OSGi console responsiveness with full diagnostic logging."""
        auth = _get_onos_auth()
        if not auth:
            raise AuthenticationError("ONOS_CREDENTIALS_NOT_CONFIGURED: Set ONOS_USERNAME and ONOS_PASSWORD environment variables.")
        user, pw = auth

        def _check():
            try:
                with socket.create_connection(("127.0.0.1", 8101), timeout=1):
                    pass
            except Exception as e:
                raise VerificationError(f"Karaf SSH port 8101 not accepting connections: {e}")
            
            client_path = locate_karaf_client("onos", self.context)
            logger.info(f"Running:\ndocker exec -i onos {client_path} -b -u {shlex.quote(user)} -p *** <<< 'system:name'")
            out, err, code = execute_karaf_command(
                "system:name",
                user=user,
                pw=pw,
                container="onos",
                context=self.context,
                timeout=10,
                runner=run_cmd,
                client_path=client_path,
            )

            safe_out = _redact_secret(out, pw)
            safe_err = _redact_secret(err, pw)
            logger.info(f"STDOUT:\n{safe_out}")
            if safe_err:
                logger.info(f"STDERR:\n{safe_err}")
            logger.info(f"Exit code:\n{code}")

            ok, detail = validate_karaf_result(
                out,
                err,
                code,
                expected_output="root",
                allow_empty=False,
                secret=pw,
            )
            if not ok:
                if code == 127:
                    raise BinaryMissingError(detail)
                if "authentication failed" in detail.lower():
                    raise AuthenticationError(detail)
                raise CommandExecutionError(detail)

            logger.info("✅ Karaf SSH administration interface executed 'system:name' -> 'root' on port 8101.")
            return True
            
        return self.karaf_retry.execute(_check, action_name="Ensure Karaf Console")

    def ensure_openflow_port(self) -> bool:
        """Idempotent check verifying OpenFlow port 6653 is accepting TCP connections."""
        def _check():
            try:
                with socket.create_connection(("127.0.0.1", 6653), timeout=2):
                    return True
            except Exception:
                return False
                
        return self.retry.execute(_check, action_name="Ensure OpenFlow Port 6653")

    def ensure(self) -> bool:
        """Executes full controller layer bootstrap idempotently."""
        self.update_lifecycle_state(STATE_ENSURING)
        try:
            with structured_logger.log_action("Controller", "ControllerManager", "ensure_onos_container"):
                self.ensure_onos_container()
            with structured_logger.log_action("Controller", "ControllerManager", "ensure_rest_api"):
                self.ensure_rest_api()
                self.context.update_state("Controller", rest_ready=True)
            with structured_logger.log_action("Controller", "ControllerManager", "ensure_karaf_console"):
                self.ensure_karaf_console()
                self.context.update_state("Controller", karaf_ready=True)
            with structured_logger.log_action("Controller", "ControllerManager", "ensure_openflow_port"):
                self.ensure_openflow_port()
                
            self.update_lifecycle_state(STATE_READY)
            return True
        except Exception as e:
            self.context.update_state("Controller", last_error=str(e), rest_ready=False, karaf_ready=False)
            self.update_lifecycle_state(STATE_FAILED, error=str(e))
            logger.error(f"❌ [CONTROLLER-FAIL] Layer 2 bootstrap failed: {e}")
            raise

    def verify(self) -> bool:
        """Non-mutating verification check of controller state."""
        self.update_lifecycle_state(STATE_VERIFYING)
        out, _, c_cont = run_cmd("docker inspect -f '{{.State.Running}}' onos 2>/dev/null")
        cont_running = (c_cont == 0 and out.lower() == "true")
        
        rest_ok = False
        auth = _get_onos_auth()
        if auth:
            try:
                resp = requests.get("http://127.0.0.1:8181/onos/v1/applications", auth=auth, timeout=2)
                rest_ok = (resp.status_code == 200)
            except Exception:
                pass
            
        port_ok = False
        try:
            with socket.create_connection(("127.0.0.1", 6653), timeout=1):
                port_ok = True
        except Exception:
            pass
            
        success = (cont_running and rest_ok and port_ok)
        self.update_lifecycle_state(STATE_READY if success else STATE_FAILED)
        return success

    def repair(self) -> bool:
        """Delegates repair execution to centralized RecoveryManager."""
        from brain.recovery.recovery_manager import RecoveryManager
        return RecoveryManager(self.context).repair_target(MANAGER_CONTROLLER, "all")

    def status(self) -> Dict[str, Any]:
        """Returns structured controller status dictionary."""
        out, _, c_cont = run_cmd("docker inspect -f '{{.State.Running}}' onos 2>/dev/null")
        cont_running = (c_cont == 0 and out.lower() == "true")
        
        rest_ok = False
        auth = _get_onos_auth()
        if auth:
            try:
                resp = requests.get("http://127.0.0.1:8181/onos/v1/applications", auth=auth, timeout=1)
                rest_ok = (resp.status_code == 200)
            except Exception:
                pass
            
        port_ok = False
        try:
            with socket.create_connection(("127.0.0.1", 6653), timeout=1):
                port_ok = True
        except Exception:
            pass
            
        return {
            "name": MANAGER_CONTROLLER,
            "state": self.context.lifecycle_states.get(MANAGER_CONTROLLER, STATE_UNINITIALIZED),
            "container_running": cont_running,
            "rest_ready": rest_ok,
            "openflow_port_listening": port_ok,
        }

if __name__ == "__main__":
    import sys
    logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
    mgr = ControllerManager()
    try:
        success = mgr.ensure()
        sys.exit(0 if success else 20)
    except Exception as e:
        logger.error(f"Fatal error during controller bootstrap: {e}")
        sys.exit(20)
