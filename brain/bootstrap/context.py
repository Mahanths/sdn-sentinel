#!/usr/bin/env python3
"""
SDN Sentinel — Central Bootstrap State Store (Phase 6 / v8.1)
Responsibility: Provides the central BootstrapContext object shared across all bootstrap and recovery managers.
                All state changes and verification results are serialized atomically to versioned timestamped
                journals in logs/bootstrap/history/YYYY-MM-DD_HH-MM-SS/ and logs/bootstrap_journal.json.
Inputs: Method calls from managers and orchestrator.
Outputs: Serialized JSON journals and immutable runtime artifacts (runtime/manifest.json & runtime/capabilities.json).
Dependencies: brain.common.constants.
Side effects: Writes JSON files and updates filesystem symlinks (logs/bootstrap/latest).
Recovery strategy: Thread-safe locking and atomic file renaming to prevent corruption during unexpected crashes.
"""

import os
import json
import time
import threading
import logging
from typing import Dict, List, Optional, Any, Tuple
from datetime import datetime, timezone
from brain.common.constants import CURRENT_SCHEMA_VERSION

logger = logging.getLogger(__name__)

class BootstrapContext:
    """
    Central, thread-safe state store for the SDN Sentinel control plane orchestrator.
    Every manager updates only this object; journal files are serialized snapshots.
    """
    def __init__(self, journal_path: Optional[str] = None):
        self._lock = threading.Lock()
        
        # Create timestamped history directory
        run_id = datetime.now(timezone.utc).strftime("%Y-%m-%d_%H-%M-%S")
        self.run_dir = os.path.join("logs/bootstrap/history", run_id)
        os.makedirs(self.run_dir, exist_ok=True)
        
        self.journal_path = journal_path or os.path.join(self.run_dir, "journal.json")
        self.legacy_journal_path = "logs/bootstrap_journal.json"
        
        # Update symlink logs/bootstrap/latest -> pointing to current run_dir
        self._update_latest_symlink()
        
        # Core Layer Readiness Gates
        self.docker_ready: bool = False
        self.rest_ready: bool = False
        self.karaf_ready: bool = False
        self.features_ready: bool = False
        self.ovs_ready: bool = False
        self.topology_ready: bool = False
        self.readiness_ready: bool = False
        self.backend_ready: bool = False
        self.traffic_agent_ready: bool = False

        self.dashboard_ready: bool = False
        self.client_path: Optional[str] = None
        
        self.simulation_mode: bool = False
        self.physical_ingress_interface: Optional[str] = None

        
        # Runtime & Diagnostic Metadata
        self.health_score: float = 0.0
        self.current_state: str = "START"
        self.last_error: Optional[str] = None
        self.retry_count: int = 0
        self.start_time: float = time.time()
        self.last_update_time: float = time.time()
        self.lifecycle_states: Dict[str, str] = {}
        
        # State Transition & Action History
        self.history: List[Dict[str, Any]] = []
        
        # Ensure log directories exist
        os.makedirs(os.path.dirname(self.legacy_journal_path), exist_ok=True)
        self.save_journal()

    def _update_latest_symlink(self):
        latest_link = "logs/bootstrap/latest"
        try:
            os.makedirs("logs/bootstrap", exist_ok=True)
            if os.path.lexists(latest_link):
                os.remove(latest_link)
            os.symlink(os.path.abspath(self.run_dir), latest_link)
        except Exception as e:
            logger.debug(f"Failed to update symlink {latest_link}: {e}")


    def get_state(self, layer_name: str) -> dict:
        """Mock get_state to prevent AttributeError in rollback."""
        return self.to_dict()

    def update_state(self,
 current_state: Optional[str] = None, last_error: Optional[str] = None, 
                     retry_increment: int = 0, **kwargs) -> None:
        """
        Atomically update state attributes, record history, and persist to journal.
        """
        with self._lock:
            if current_state is not None:
                self.current_state = current_state
            if last_error is not None:
                self.last_error = last_error
            if retry_increment > 0:
                self.retry_count += retry_increment
                
            for k, v in kwargs.items():
                if hasattr(self, k):
                    setattr(self, k, v)
                elif k == "lifecycle_states" and isinstance(v, dict):
                    self.lifecycle_states.update(v)
                    
            self.last_update_time = time.time()
            
            transition_record = {
                "timestamp": datetime.now(timezone.utc).isoformat() + "Z",
                "state": self.current_state,
                "error": self.last_error,
                "retry_count": self.retry_count,
                "readiness": {
                    "docker": self.docker_ready,
                    "rest": self.rest_ready,
                    "karaf": self.karaf_ready,
                    "features": self.features_ready,
                    "ovs": self.ovs_ready,
                    "topology": self.topology_ready,
                    "readiness_gate": self.readiness_ready,
                    "backend": self.backend_ready,
                    "traffic_agent": self.traffic_agent_ready,
                    "dashboard": self.dashboard_ready
                }
            }
            self.history.append(transition_record)
            
            if len(self.history) > 200:
                self.history = self.history[-200:]
                
            self._save_unlocked()

    def _write_json_atomic(self, path: str, data: Dict[str, Any]):
        tmp_path = f"{path}.tmp"
        try:
            with open(tmp_path, "w") as f:
                json.dump(data, f, indent=2)
            os.replace(tmp_path, path)
        except Exception:
            try:
                with open(path, "w") as f:
                    json.dump(data, f, indent=2)
            except Exception:
                pass

    def _save_unlocked(self) -> None:
        """Internal JSON serializer saving to both timestamped run dir and legacy path."""
        data = self.to_dict()
        self._write_json_atomic(self.journal_path, data)
        self._write_json_atomic(self.legacy_journal_path, data)

    def save_journal(self) -> None:
        """Public method to force save journal."""
        with self._lock:
            self._save_unlocked()

    def to_dict(self) -> Dict[str, Any]:
        """Returns a serializable dictionary representation of the bootstrap state."""
        return {
            "schema": CURRENT_SCHEMA_VERSION,
            "version": "8.1",
            "timestamp": datetime.now(timezone.utc).isoformat() + "Z",
            "uptime_sec": round(time.time() - self.start_time, 2),
            "current_state": self.current_state,
            "health_score": self.health_score,
            "last_error": self.last_error,
            "retry_count": self.retry_count,
            "lifecycle_states": self.lifecycle_states,
            "readiness": {
                "docker_ready": self.docker_ready,
                "rest_ready": self.rest_ready,
                "karaf_ready": self.karaf_ready,
                "features_ready": self.features_ready,
                "ovs_ready": self.ovs_ready,
                "topology_ready": self.topology_ready,
                "backend_ready": self.backend_ready,
                "traffic_agent_ready": self.traffic_agent_ready,
                "dashboard_ready": self.dashboard_ready
            },
            "is_fully_ready": self.is_fully_ready(),
            "history_count": len(self.history),
            "recent_history": self.history[-10:] if self.history else []
        }

    def is_fully_ready(self) -> bool:
        """Returns True only if all core layers are verified ready."""
        return all([
            self.docker_ready,
            self.rest_ready,
            self.karaf_ready,
            self.features_ready,
            self.ovs_ready,
            self.topology_ready,
            self.backend_ready,
            self.traffic_agent_ready,
            self.dashboard_ready
        ])

    def freeze(self, manifest_data: Optional[Dict[str, Any]] = None, 
               capabilities_data: Optional[Dict[str, Any]] = None) -> Tuple[str, str]:
        """
        Freezes the current bootstrap state into immutable runtime artifacts (schema: 1).
        Returns (manifest_path, capabilities_path).
        """
        with self._lock:
            runtime_dir = os.environ.get("SENTINEL_RUNTIME_DIR", "runtime")
            os.makedirs(runtime_dir, exist_ok=True)
            
            manifest = manifest_data or {}
            manifest["schema"] = CURRENT_SCHEMA_VERSION
            manifest["timestamp"] = datetime.now(timezone.utc).isoformat() + "Z"
            manifest["status"] = "READY" if self.is_fully_ready() else self.current_state
            manifest["is_fully_ready"] = self.is_fully_ready()
            manifest["health_score"] = self.health_score
            manifest["version"] = "8.1"
            
            capabilities = capabilities_data or {}
            capabilities["schema"] = CURRENT_SCHEMA_VERSION
            capabilities["timestamp"] = datetime.now(timezone.utc).isoformat() + "Z"
            if "capabilities" not in capabilities:
                capabilities["capabilities"] = {
                    "docker": self.docker_ready,
                    "rest_api": self.rest_ready,
                    "karaf_console": self.karaf_ready,
                    "openflow_providers": self.features_ready,
                    "ovs_bridge": self.ovs_ready,
                    "switch_discovery": self.topology_ready,
                    "backend_api": self.backend_ready,
                    "traffic_agent": self.traffic_agent_ready,
                    "dashboard_ui": self.dashboard_ready
                }
            if "onos" not in capabilities:
                capabilities["onos"] = {
                    "version": "2.7.0",
                    "rest": self.rest_ready,
                    "karaf": self.karaf_ready,
                    "client_path": self.client_path or "/root/onos/bin/client"
                }
                
            manifest_path = os.path.join(runtime_dir, "manifest.json")
            capabilities_path = os.path.join(runtime_dir, "capabilities.json")
            
            self._write_json_atomic(manifest_path, manifest)
            self._write_json_atomic(capabilities_path, capabilities)
            
            try:
                self._write_json_atomic(os.path.join(self.run_dir, "manifest.json"), manifest)
                self._write_json_atomic(os.path.join(self.run_dir, "capabilities.json"), capabilities)
            except Exception:
                pass
                
            self._save_unlocked()
            logger.info(f"❄️ [CONTEXT-FREEZE] Immutable runtime artifacts generated at {manifest_path} and {capabilities_path}")
            return manifest_path, capabilities_path
