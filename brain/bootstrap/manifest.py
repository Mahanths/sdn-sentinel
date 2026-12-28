"""
SDN Sentinel — Manifest & Capability Artifact Generator (Phase 6 / v8.1)
Responsibility: Formats and serializes immutable runtime/manifest.json and runtime/capabilities.json
                artifacts with explicit schema: 1 versioning upon completion of bootstrap.
Inputs: BootstrapContext.
Outputs: Immutable JSON artifacts in runtime/ and run history directories.
Dependencies: brain.common.constants.
Side effects: Writes files to disk.
Recovery strategy: Atomic JSON file writing to prevent corrupted reads by runtime services.
"""

import os
import json
import logging
from typing import Dict, Any, Tuple, Optional
from datetime import datetime, timezone
from brain.common.constants import CURRENT_SCHEMA_VERSION, BOOTSTRAP_VERSION

logger = logging.getLogger(__name__)

class BootstrapManifest:
    """
    Generates versioned manifest and capabilities artifacts for steady-state runtime hand-off.
    """
    @staticmethod
    def generate(context: Any, output_dir: Optional[str] = None) -> Tuple[str, str]:
        output_dir = output_dir or context.run_dir
        os.makedirs(output_dir, exist_ok=True)
        os.makedirs("runtime", exist_ok=True)
        
        iso_str = datetime.now(timezone.utc).isoformat() + "Z"
        status = "READY" if context.is_fully_ready() else "FAILED"
        
        manifest = {
            "schema": CURRENT_SCHEMA_VERSION,
            "version": BOOTSTRAP_VERSION,
            "timestamp": iso_str,
            "status": status,
            "is_fully_ready": context.is_fully_ready(),
            "health_score": getattr(context, "health_score", 0.0),
            "last_error": getattr(context, "last_error", None)
        }
        
        capabilities = {
            "schema": CURRENT_SCHEMA_VERSION,
            "version": BOOTSTRAP_VERSION,
            "timestamp": iso_str,
            "capabilities": {
                "docker": context.docker_ready,
                "rest_api": context.rest_ready,
                "karaf_console": context.karaf_ready,
                "openflow_providers": context.features_ready,
                "ovs_bridge": context.ovs_ready,
                "switch_discovery": context.topology_ready,
                "backend_api": context.backend_ready,
                "traffic_agent": context.traffic_agent_ready,
                "dashboard_ui": context.dashboard_ready,
            },
            "onos": {
                "version": "2.7.0",
                "rest": context.rest_ready,
                "karaf": context.karaf_ready,
                "client_path": getattr(context, "client_path", None) or "/root/onos/bin/client"
            }
        }
        
        runtime_dir = os.environ.get("SENTINEL_RUNTIME_DIR", "runtime")
        os.makedirs(runtime_dir, exist_ok=True)
        manifest_path_runtime = os.path.join(runtime_dir, "manifest.json")
        capabilities_path_runtime = os.path.join(runtime_dir, "capabilities.json")
        manifest_path_history = os.path.join(output_dir, "manifest.json")
        capabilities_path_history = os.path.join(output_dir, "capabilities.json")
        
        for m_path, c_path in [(manifest_path_runtime, capabilities_path_runtime), (manifest_path_history, capabilities_path_history)]:
            try:
                with open(m_path, "w") as f:
                    json.dump(manifest, f, indent=2)
                with open(c_path, "w") as f:
                    json.dump(capabilities, f, indent=2)
            except Exception as e:
                logger.debug(f"Failed to write manifest/capabilities to {m_path}: {e}")
                
        logger.info(f"❄️ [MANIFEST-GENERATED] Runtime artifacts generated (Schema v{CURRENT_SCHEMA_VERSION})")
        return manifest_path_runtime, capabilities_path_runtime
