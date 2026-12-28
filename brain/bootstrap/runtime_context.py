"""
SDN Sentinel — Read-Only Runtime Context (Phase 6 / v8.1)
Responsibility: Provides read-only runtime access to immutable system state and capabilities
                generated during the compiler-style bootstrap phase.
Inputs: Path to runtime/manifest.json and runtime/capabilities.json.
Outputs: Immutable property and capability queries for long-running services (e.g., api_server.py).
Dependencies: brain.common.constants.
Side effects: Reads JSON files from disk.
Recovery strategy: If manifest or capabilities are missing/invalid, raises RuntimeError forcing
                   the operator or supervisor to rerun bootstrap.
"""

import os
import json
import logging
from typing import Dict, Any, Optional
from datetime import datetime, timezone
from brain.common.constants import CURRENT_SCHEMA_VERSION

logger = logging.getLogger(__name__)

class RuntimeContext:
    """
    Immutable read-only view of system state and capabilities for runtime services.
    Enforces clean boundary separation between startup orchestration and steady-state operation.
    """
    def __init__(self, manifest: Dict[str, Any], capabilities: Dict[str, Any]):
        self.manifest = manifest
        self.capabilities = capabilities
        self.schema_version = manifest.get("schema", capabilities.get("schema", CURRENT_SCHEMA_VERSION))
        self.load_timestamp = datetime.now(timezone.utc).isoformat() + "Z"
        
        if self.schema_version != CURRENT_SCHEMA_VERSION:
            logger.warning(f"⚠️ [SCHEMA-MISMATCH] Runtime loaded schema v{self.schema_version}, expected v{CURRENT_SCHEMA_VERSION}")

    @classmethod
    def load(cls, manifest_path: str = None, 
             capabilities_path: str = None) -> 'RuntimeContext':
        """
        Loads and validates the immutable manifest and capabilities artifacts from disk.
        """
        runtime_dir = os.environ.get("SENTINEL_RUNTIME_DIR", "runtime")
        if not manifest_path: manifest_path = os.path.join(runtime_dir, "manifest.json")
        if not capabilities_path: capabilities_path = os.path.join(runtime_dir, "capabilities.json")
        if not os.path.exists(manifest_path):
            raise RuntimeError(f"Manifest artifact not found at {manifest_path}. Has bootstrap completed?")
        if not os.path.exists(capabilities_path):
            raise RuntimeError(f"Capabilities artifact not found at {capabilities_path}. Has bootstrap completed?")
            
        try:
            with open(manifest_path, "r") as f:
                manifest = json.load(f)
            with open(capabilities_path, "r") as f:
                capabilities = json.load(f)
        except Exception as e:
            raise RuntimeError(f"Failed to parse runtime artifacts: {e}")
            
        logger.info(f"🔓 [RUNTIME-LOAD] Loaded RuntimeContext (Schema v{manifest.get('schema', 1)})")
        return cls(manifest, capabilities)

    def is_ready(self) -> bool:
        """Returns True if the bootstrap manifest indicates a fully ready system."""
        return self.manifest.get("status") == "READY" or self.manifest.get("is_fully_ready", False)

    def get_capability(self, key: str, default: Any = None) -> Any:
        """Queries an immutable capability flag generated during bootstrap."""
        return self.capabilities.get("capabilities", self.capabilities).get(key, default)

    def get_manifest_property(self, key: str, default: Any = None) -> Any:
        """Queries a top-level property from the startup manifest."""
        return self.manifest.get(key, default)

    def to_dict(self) -> Dict[str, Any]:
        """Returns structured representation of runtime context."""
        return {
            "schema": self.schema_version,
            "load_timestamp": self.load_timestamp,
            "is_ready": self.is_ready(),
            "manifest_summary": {
                "status": self.manifest.get("status"),
                "timestamp": self.manifest.get("timestamp"),
                "version": self.manifest.get("version"),
            },
            "capabilities_count": len(self.capabilities.get("capabilities", self.capabilities))
        }
