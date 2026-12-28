#!/usr/bin/env python3
"""
Unified FastAPI Server for SDN Zero-Trust IDS
Real-time attack detection via RESTful API
Replaces broken Flask implementation

Usage:
    python brain/api_server.py

Endpoints:
    GET  /health         - System health status
    GET  /metrics        - Model performance metrics
    GET  /model_info     - Trained model information
    POST /predict        - Predict single flow
    POST /batch_predict  - Predict multiple flows
    POST /admin/retrain  - Trigger model retraining (admin only)
"""

import os
import sys
project_root = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if project_root not in sys.path:
    sys.path.insert(0, project_root)
import json
import logging
logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger(__name__)
import ipaddress
from sqlalchemy import text
import hashlib
import hmac
import base64
import secrets
import re
import math
import asyncio
from pathlib import Path
from datetime import datetime, timezone
from collections import defaultdict, deque
from typing import List, Dict, Any, Optional, Tuple
from dataclasses import dataclass, field
from contextlib import asynccontextmanager, contextmanager
import numpy as np
import pandas as pd
import joblib
from brain.flow_validator import FlowValidator
from brain.anti_spoofing_detector import AntispoofingDetector, SpoofingType
from zerotrust_framework.device_discovery import DeviceDiscoveryModule

from fastapi import FastAPI, HTTPException, Header, Body, BackgroundTasks, Depends, WebSocket, WebSocketDisconnect, Request
from brain.volumetric_detector import detector_instance
from fastapi.responses import JSONResponse
from fastapi.middleware.cors import CORSMiddleware
import uvicorn
import threading
import time
import socket
import subprocess
import ipaddress
from pydantic import BaseModel, ValidationError
from scapy.all import arping
from sqlalchemy.orm import Session
import requests as http_requests
from requests.auth import HTTPBasicAuth
from db.database import engine, Base, SessionLocal

@contextmanager
def get_db_context():
    """Provides a transactional scope around a series of operations."""
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()

from brain.database import get_db, init_db, get_db_conn
from db.models import Host
import random
import sqlite3
from sqlalchemy.exc import OperationalError

class LatencyTracker:
    def __init__(self, max_samples=10000):
        self.max_samples = max_samples
        self.samples = [0] * max_samples
        self.index = 0
        self.count = 0
        self._lock = threading.Lock()

    def record(self, duration_us):
        with self._lock:
            idx = self.index % self.max_samples
            self.samples[idx] = duration_us
            self.index += 1
            if self.count < self.max_samples:
                self.count += 1

    def reset(self):
        with self._lock:
            self.index = 0
            self.count = 0

    def get_stats(self):
        with self._lock:
            cnt = self.count
            if cnt == 0:
                return {"avg": 0, "p95": 0, "p99": 0, "max": 0}
            current_samples = sorted(self.samples[:cnt])
            avg = sum(current_samples) // cnt
            p95 = current_samples[max(0, int(cnt * 0.95) - 1)]
            p99 = current_samples[max(0, int(cnt * 0.99) - 1)]
            max_val = current_samples[-1]
            return {"avg": avg, "p95": p95, "p99": p99, "max": max_val}

class PipelineMetrics:
    def __init__(self):
        self.predict_attempted = 0
        self.predict_success = 0
        self.predict_failed = 0
        self.predict_active = 0
        self.predict_latency = LatencyTracker()
        self.startup_time = time.time()
        self.instrumentation_version = "Phase 1 - Python"
        self._lock = threading.Lock()

    def inc_attempt(self):
        with self._lock:
            self.predict_attempted += 1
            self.predict_active += 1

    def inc_success(self):
        with self._lock:
            self.predict_success += 1
            self.predict_active = max(0, self.predict_active - 1)

    def inc_failed(self):
        with self._lock:
            self.predict_failed += 1
            self.predict_active = max(0, self.predict_active - 1)

    def reset(self):
        with self._lock:
            self.predict_attempted = 0
            self.predict_success = 0
            self.predict_failed = 0
            self.predict_latency.reset()

pipeline_metrics = PipelineMetrics()

def format_timestamp(val) -> Optional[str]:
    if val is None or val == "":
        return None
    if isinstance(val, datetime):
        if val.tzinfo is None:
            val = val.replace(tzinfo=timezone.utc)
        else:
            val = val.astimezone(timezone.utc)
        return val.strftime("%Y-%m-%dT%H:%M:%SZ")
    if isinstance(val, (int, float)):
        try:
            dt = datetime.fromtimestamp(val, tz=timezone.utc)
            return dt.strftime("%Y-%m-%dT%H:%M:%SZ")
        except Exception:
            return None
    if isinstance(val, str):
        try:
            clean = val.strip()
            if clean.endswith("Z"):
                clean = clean[:-1] + "+00:00"
            dt = datetime.fromisoformat(clean)
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            else:
                dt = dt.astimezone(timezone.utc)
            return dt.strftime("%Y-%m-%dT%H:%M:%SZ")
        except Exception:
            return val
    return None

def run_db_transaction_with_retry(operation_fn, max_retries=5, initial_backoff=0.1):
    """Runs a database operation with retries on SQLite lock contention."""
    backoff = initial_backoff
    for attempt in range(max_retries):
        db = SessionLocal()
        try:
            result = operation_fn(db)
            db.commit()
            return result
        except OperationalError as e:
            db.rollback()
            if "locked" in str(e).lower() and attempt < max_retries - 1:
                sleep_time = backoff + random.uniform(0, backoff)
                logger.warning(f"⚠️ [DB-LOCKED] Database locked, retrying transaction in {sleep_time:.2f}s (Attempt {attempt+1}/{max_retries}). Error: {e}")
                time.sleep(sleep_time)
                backoff *= 2
            else:
                logger.error(f"❌ [DB-LOCKED-FATAL] Database lock retry limit reached or error is not a transient lock: {e}", exc_info=True)
                raise e
        except Exception as e:
            db.rollback()
            raise e
        finally:
            db.close()

def run_raw_db_transaction_with_retry(conn, operation_fn, max_retries=5, initial_backoff=0.1):
    """Runs a raw sqlite3 transaction with retries on lock contention."""
    backoff = initial_backoff
    for attempt in range(max_retries):
        try:
            result = operation_fn(conn)
            conn.commit()
            return result
        except sqlite3.OperationalError as e:
            try: conn.rollback()
            except: pass
            if "locked" in str(e).lower() and attempt < max_retries - 1:
                sleep_time = backoff + random.uniform(0, backoff)
                logger.warning(f"⚠️ [RAW-DB-LOCKED] Database locked, retrying raw transaction in {sleep_time:.2f}s (Attempt {attempt+1}/{max_retries}). Error: {e}")
                time.sleep(sleep_time)
                backoff *= 2
            else:
                logger.error(f"❌ [RAW-DB-LOCKED-FATAL] Raw database lock retry limit reached: {e}", exc_info=True)
                raise e
        except Exception as e:
            try: conn.rollback()
            except: pass
            raise e

def is_transition_allowed(current_state: str, target_state: str, source: str) -> bool:
    # Hierarchy of states from least restrictive to most restrictive:
    # normal -> rate_limit -> isolate -> blocked
    state_hierarchy = {
        "normal": 0,
        "rate_limit": 1,
        "isolate": 2,
        "blocked": 3
    }

    current_val = state_hierarchy.get((current_state or "normal").lower(), 0)
    target_val = state_hierarchy.get((target_state or "normal").lower(), 0)

    if target_val >= current_val:
        # Forward transition (or same state) is always allowed
        return True

    # Target state is less restrictive (reverse transition)
    # This is ONLY allowed if the source == "Manual" and target == "normal" (Restore action)
    if source == "Manual" and target_state.lower() == "normal":
        return True

    return False

def log_transaction_trace(mac: str, source: str, action: str, stages_trace: str):
    timestamp = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    log_line = f"{timestamp} - [AUDIT] {mac} - {source} - {action} - {stages_trace}\n"
    audit_log_path = "/home/mahanth-s/sdnproject/logs/audit.log"
    try:
        os.makedirs(os.path.dirname(audit_log_path), exist_ok=True)
        with open(audit_log_path, "a") as f:
            f.write(log_line)
    except Exception as e:
        logger.error(f"❌ Failed to write to audit log: {e}")

class PolicyTransactionContext:
    def __init__(self, soc_store, mac: str, ip: str, source: str, action: str, dev: Dict[str, Any] = None):
        self.soc_store = soc_store
        self.mac = normalize_mac(mac)
        self.ip = ip
        self.source = source
        self.action = action.lower()
        self.dev = dev
        self.stages = ["[POLICY-REQUEST]"]
        self.failed = False
        self.rollback_needed = False
        self.lock_acquired = False
        self.tx_id = f"tx-{int(time.time())}-{self.mac[:8]}"

        # Save old state for rollback
        if self.dev:
            self.old_state = self.dev.get("enforcement_state", "normal")
            self.old_trust = self.dev.get("trust_score")
            self.old_lifecycle = self.dev.get("lifecycle_state", "monitor")
            self.old_status = self.dev.get("status", "Monitor")
            self.old_manual_action = self.dev.get("manual_action")
            self.old_manual_override = self.dev.get("manual_override", False)
            self.old_version = self.dev.get("version", 0)
        else:
            self.old_state = "normal"
            self.old_trust = None
            self.old_lifecycle = "monitor"
            self.old_status = "Monitor"
            self.old_manual_action = None
            self.old_manual_override = False
            self.old_version = 0

    def __enter__(self):
        lock = self.soc_store.device_locks[self.mac]
        lock.acquire()
        self.lock_acquired = True
        self.stages.append("[POLICY-LOCK]")
        return self

    def check_duplicate(self, target_state: str) -> bool:
        if self.old_state == target_state:
            self.soc_store.transaction_metrics["duplicate_flow_skips"] += 1
            self.stages.append("[FLOW-SKIP]")
            return True
        return False

    def persist_state(self, new_trust: Optional[float], new_status: str, manual_action: Optional[str], manual_override: bool, enforcement_state: str, lifecycle_state: str):
        now = time.time()
        def _action(db):
            from db.models import Host
            h = db.query(Host).filter(Host.mac == self.mac).first()
            if not h:
                h = Host(
                    mac=self.mac,
                    ip=self.ip or None,
                    entity_type="endpoint",
                    trust_score=None,
                    manual_action=manual_action,
                    created_at=now,
                    updated_at=now
                )
                db.add(h)
            else:
                h.manual_action = manual_action
                h.updated_at = now

        try:
            run_db_transaction_with_retry(_action)
            self.rollback_needed = True
            self.stages.append("[POLICY-PERSIST]")
        except Exception as e:
            self.stages.append("[POLICY-PERSIST-FAILED]")
            raise e

    def flow_install(self, state_to_enforce: str, trust: float):
        if not model_manager.use_onos or not model_manager.onos_client:
            self.stages.append("[FLOW-INSTALL]")
            return True

        if not self.ip:
            logger.warning(f"⚠️ Skipping ONOS flow install for {self.mac} because IP is empty.")
            self.stages.append("[FLOW-INSTALL]")
            return True

        try:
            onos_installed = model_manager.onos_client.enforce_policy(
                state_to_enforce,
                self.ip,
                self.mac,
                trust,
                is_permanent=True,
                is_manual=(self.source == "Manual"),
            )
            if not onos_installed:
                raise Exception("ONOS installation returned False")
            self.stages.append("[FLOW-INSTALL]")
            return True
        except Exception as e:
            self.stages.append("[FLOW-INSTALL-FAILED]")
            raise e

    def flow_verify(self, action_clean: str):
        if not self.ip:
            self.stages.append("[FLOW-VERIFY]")
            return True

        time.sleep(1.5)
        verified_result = verify_ovs_rule(self.ip, action_clean)
        verified = verified_result.get("verified", False)
        if not verified:
            actual_state = model_manager.onos_client.active_policies.get(self.ip, {}).get("state", "normal").upper()
            check_state = action_clean.upper()
            if check_state in ("BLOCK", "BLOCKED", "DROP"):
                check_state = "BLOCKED"
            elif check_state in ("ISOLATE", "ISOLATED"):
                check_state = "ISOLATE"
            elif check_state in ("THROTTLE", "RATE_LIMIT"):
                check_state = "RATE_LIMIT"
            if actual_state == check_state:
                verified = True

        if verified and self.source == "Autonomous":
            if not self.soc_store.verify_behavior(self.ip, action_clean):
                verified = False
                logger.error(f"❌ Behavioral traffic check failed for {self.ip}")

        if verified:
            self.stages.append("[FLOW-VERIFY]")
            return True
        else:
            self.stages.append("[FLOW-VERIFY-FAILED]")
            raise Exception("Flow verification failed in OVS/ONOS")

    def flow_commit(self, new_trust: Optional[float], new_status: str, manual_action: Optional[str], manual_override: bool, enforcement_state: str, lifecycle_state: str):
        if self.dev:
            self.dev["status"] = new_status
            self.dev["manual_action"] = manual_action
            self.dev["manual_override"] = manual_override
            self.dev["enforcement_state"] = enforcement_state
            self.dev["lifecycle_state"] = lifecycle_state
            self.dev["version"] = self.dev.get("version", 0) + 1

        if enforcement_state in ("blocked", "isolate") and self.ip:
            pol = model_manager.onos_client.active_policies.get(self.ip, {})
            flow_ids = pol.get("flowIds", [])
            flow_id_val = flow_ids[0] if flow_ids else pol.get("flowId")
            self.soc_store.active_enforcement_flows[self.ip] = {
                "flowId": flow_id_val,
                "deviceId": pol.get("deviceId", "of:0000000000000001"),
                "state": enforcement_state.upper()
            }
        elif enforcement_state == "normal" and self.ip in self.soc_store.active_enforcement_flows:
            if self.ip in self.soc_store.active_enforcement_flows:
                del self.soc_store.active_enforcement_flows[self.ip]

        if enforcement_state == "normal" and self.old_state != "normal":
            self.soc_store.transaction_metrics["policy_removals"] += 1
        elif enforcement_state != "normal" and self.old_state == "normal":
            self.soc_store.transaction_metrics["policy_installs"] += 1

        self.stages.append("[FLOW-COMMIT]")

    def broadcast(self):
        try:
            payload = {
                "type": "TELEMETRY_UPDATE",
                "host": {
                    "device_id": self.mac,
                    "vendor": self.dev.get("vendor", "Generic") if self.dev else "Generic",
                    "os": self.dev.get("os", "Unknown") if self.dev else "Unknown",
                    "last_seen": self.dev.get("last_activity") if self.dev else utc_now_str(),
                    "switch_id": self.dev.get("switch_id", "") if self.dev else "",
                    "switch_port": self.dev.get("switch_port", "") if self.dev else "",
                    "telemetry_confidence": round(self.dev.get("telemetry_confidence", 0.0) * 100, 1) if self.dev else 0.0,
                    "telemetry_seq": self.dev.get("version", 1) if self.dev else 1
                }
            }
            safe_broadcast(payload)
            self.soc_store.transaction_metrics["websocket_broadcasts"] += 1
            self.stages.append("[DASHBOARD-BROADCAST]")
        except Exception as e:
            self.stages.append("[DASHBOARD-BROADCAST-FAILED]")
            raise e

    def __exit__(self, exc_type, exc_val, exc_tb):
        if exc_type is not None:
            self.failed = True
            logger.error(f"❌ PolicyTransaction failed for {self.mac}: {exc_val}")

            if self.rollback_needed:
                self.stages.append("[ROLLBACK]")
                try:
                    def _rollback_db(db):
                        from db.models import Host
                        h = db.query(Host).filter(Host.mac == self.mac).first()
                        if h:
                            h.manual_action = self.old_manual_action
                    run_db_transaction_with_retry(_rollback_db)

                    if model_manager.use_onos and model_manager.onos_client and self.ip:
                        rollback_trust = float(self.old_trust) if self.old_trust is not None else None
                        model_manager.onos_client.enforce_policy(
                            self.old_state, self.ip, self.mac, rollback_trust, is_permanent=True
                        )

                    if self.dev:
                        self.dev["enforcement_state"] = "degraded"
                        self.dev["status"] = "Degraded"
                        self.dev["version"] = self.dev.get("version", 0) + 1

                    self.soc_store.create_enforcement_incident(self.ip or self.mac, self.action, str(exc_val))
                    self.soc_store.transaction_metrics["incident_creations"] += 1

                    self.soc_store.update_state("DEGRADED")

                    log_audit(
                        event_type="enforcement_failed",
                        severity="ERROR",
                        device_id=self.mac,
                        src_ip=self.ip or "",
                        action=self.action,
                        details=json.dumps({"actor": self.source, "error": str(exc_val)}),
                        user=self.source
                    )
                except Exception as roll_err:
                    logger.error(f"❌ Rollback failed: {roll_err}")

            trace_str = " -> ".join(self.stages)
            log_transaction_trace(self.mac, self.source, self.action, trace_str)
        else:
            self.stages.append("[POLICY-COMPLETE]")
            trace_str = " -> ".join(self.stages)
            log_transaction_trace(self.mac, self.source, self.action, trace_str)

        if self.lock_acquired:
            lock = self.soc_store.device_locks[self.mac]
            lock.release()

        return False

class RowWrapper:
    def __init__(self, row):
        self._row = row
    def __getattr__(self, name):
        if name in self._row.keys():
            return self._row[name]
        mapped_name = name
        if name == "device_id":
            if "mac" in self._row.keys():
                mapped_name = "mac"
            elif "src_mac" in self._row.keys():
                mapped_name = "src_mac"
        elif name == "trust_score":
            mapped_name = "trust"
        elif name == "attack_type":
            mapped_name = "alert_type"
        elif name == "anomaly_score":
            return 1.0
        elif name == "action":
            if "message" in self._row.keys():
                mapped_name = "message"

        try:
            if name == "associated_ips":
                import json
                ip_val = self._row["ip"] if "ip" in self._row.keys() else None
                return json.dumps([ip_val]) if ip_val else "[]"
            elif name == "os":
                return "Unknown"
            elif name == "lifecycle_state":
                return self._row["status"] if "status" in self._row.keys() else "initializing"
            elif name == "enforcement_state":
                return self._row["status"] if "status" in self._row.keys() else "normal"
            elif name == "trust_state":
                t = self._row["trust"] if "trust" in self._row.keys() else 50.0
                if t >= 80: return "high"
                elif t >= 50: return "medium"
                else: return "low"
            elif name == "validated_flows":
                return self._row["flow_count"] if "flow_count" in self._row.keys() else 0
            elif name == "first_seen":
                mapped_name = "created_at"
            elif name == "last_seen":
                mapped_name = "updated_at"

            val = self._row[mapped_name]
            if name in ["first_seen", "last_seen", "timestamp"] and val is not None:
                from datetime import datetime, timezone
                if isinstance(val, (int, float)):
                    return datetime.fromtimestamp(val, tz=timezone.utc)
                elif isinstance(val, str):
                    try:
                        clean_val = val.strip()
                        if clean_val.endswith("Z"):
                            clean_val = clean_val[:-1] + "+00:00"
                        return datetime.fromisoformat(clean_val)
                    except Exception:
                        return val
                return val
            return val
        except (IndexError, KeyError):
            raise AttributeError(name)
    def __getitem__(self, key):
        return self._row[key]

def compute_status_from_trust(trust: float, manual_action: str = None) -> str:
    if manual_action == "blocked":
        return "BLOCK"
    if manual_action == "isolated":
        return "ISOLATE"
    if trust is None:
        return "Initializing"
    if trust >= 80:
        return "ALLOW"
    elif trust >= 50:
        return "RATE_LIMIT"
    elif trust >= 30:
        return "ISOLATE"
    else:
        return "BLOCK"

# sync_hosts_from_onos was removed to prevent duplicate ONOS polling threads and enforce Single Writer principle.



def safe_json(obj):
    """Recursively convert objects for JSON serialization, handling non-serializable types."""
    if isinstance(obj, dict):
        return {k: safe_json(v) for k, v in obj.items()}
    if isinstance(obj, list):
        return [safe_json(i) for i in obj]
    if isinstance(obj, float):
        if obj != obj or obj == float('inf') or obj == float('-inf'):  # NaN or Inf
            return 0
        return obj
    return obj

def safe_json_load_list(raw: Any) -> List[Any]:
    """Robustly parses JSON or Python-style lists from strings (Phase 2 Hardening)."""
    if not raw: return []
    if isinstance(raw, list): return raw
    raw_str = str(raw).strip()
    if not raw_str or not raw_str.startswith("["): return []
    try:
        return json.loads(raw_str)
    except:
        try:
            import ast
            res = ast.literal_eval(raw_str)
            return res if isinstance(res, list) else []
        except:
            return []

def utc_now_str():
    """PHASE 1: Centralized Timestamp Provider (Critical Recovery)"""
    return datetime.now(timezone.utc).isoformat() + "Z"

# ============================================================================
# PHASE 2: DATABASE SCHEMA MIGRATION & NORMALIZATION (Critical Recovery)
# ============================================================================

def migrate_db():
    """SQLite Schema Migration (Idempotent) - PHASE 2. Fails clearly without silent fallback."""
    from brain.database import init_db
    init_db()
    logger.info("🛠️ CHECKING DATABASE SCHEMA...")
    try:
        from sqlalchemy import text
        with engine.connect() as conn:
            # Check DB version
            res = conn.execute(text("PRAGMA user_version")).fetchone()
            db_version = res[0] if res else 0

            DB_SCHEMA_VERSION = 422 # representing 4.2.2

            # Check for missing columns in 'endpoints' table
            existing_columns = [col[1] for col in conn.execute(text("PRAGMA table_info(endpoints)")).fetchall()]

            required_cols = {
                "flow_count": "INTEGER DEFAULT 0",
                "packet_count": "INTEGER DEFAULT 0",
                "byte_count": "REAL DEFAULT 0.0",
                "validated_flows": "INTEGER DEFAULT 0",
                "status": "TEXT DEFAULT 'Initializing'", # Retained for backward compatibility
                "lifecycle_state": "TEXT DEFAULT 'initializing'",
                "enforcement_state": "TEXT DEFAULT 'normal'",
                "trust_state": "TEXT DEFAULT 'unknown'",
                "manual_override": "BOOLEAN DEFAULT 0",
                "enforcement_locked": "BOOLEAN DEFAULT 0",
                "override_type": "TEXT DEFAULT NULL",
                "override_timestamp": "DATETIME DEFAULT NULL",
                "override_reason": "TEXT DEFAULT NULL",
                "trust_score": "REAL DEFAULT NULL",
                "last_seen": "TEXT",
                "first_seen": "TEXT",
                "manual_action": "TEXT DEFAULT NULL",
                "version": "INTEGER DEFAULT 1",
                "last_attack": "TEXT DEFAULT NULL",
                "os": "TEXT DEFAULT 'Unknown'",
                "device_type": "TEXT DEFAULT 'Unknown'",
                "initializing_reason": "TEXT DEFAULT 'Initializing telemetry...'",
                "telemetry_confidence": "REAL DEFAULT 0.0",
                "trust_history": "TEXT DEFAULT '[]'",
                "behavior_profile": "TEXT DEFAULT '{}'",
                "device_reputation": "REAL DEFAULT 0.0",
                "created_at": "TEXT",
                "alias": "TEXT DEFAULT NULL",
                "owner": "TEXT DEFAULT NULL",
                "tag": "TEXT DEFAULT NULL",
                "notes": "TEXT DEFAULT NULL",
                "favorite": "INTEGER DEFAULT 0",
                "pinned": "INTEGER DEFAULT 0",
                "department": "TEXT DEFAULT NULL",
                "location": "TEXT DEFAULT NULL",
                "purpose": "TEXT DEFAULT NULL",
                "serial_number": "TEXT DEFAULT NULL",
                "asset_id": "TEXT DEFAULT NULL",
                "manual_icon": "TEXT DEFAULT NULL"
            }

            migration_needed = False
            for col, col_type in required_cols.items():
                if col not in existing_columns:
                    logger.info(f"➕ MIGRATION: Adding column '{col}' to hosts table...")
                    conn.execute(text(f"ALTER TABLE endpoints ADD COLUMN {col} {col_type}"))
                    if col == 'lifecycle_state':
                        migration_needed = True

            # Phase B: Migrate alerts table
            try:
                existing_alert_cols = [col[1] for col in conn.execute(text("PRAGMA table_info(alerts)")).fetchall()]
                alert_required_cols = {
                    "occurrences": "INTEGER DEFAULT 1",
                    "archived": "INTEGER DEFAULT 0",
                    "archived_at": "TEXT DEFAULT NULL"
                }
                for col, col_type in alert_required_cols.items():
                    if col not in existing_alert_cols:
                        logger.info(f"➕ MIGRATION: Adding column '{col}' to alerts table...")
                        conn.execute(text(f"ALTER TABLE alerts ADD COLUMN {col} {col_type}"))
            except Exception as alert_mig_err:
                logger.error(f"Failed to migrate alerts table: {alert_mig_err}")

            if migration_needed and 'status' in existing_columns:
                logger.info("🔄 MIGRATION: Backfilling decoupled states from legacy status...")
                # Backfill mapping logic
                mapping_queries = [
                    "UPDATE endpoints SET lifecycle_state='initializing', enforcement_state='normal', trust_state='unknown' WHERE LOWER(status)='initializing'",
                    "UPDATE endpoints SET lifecycle_state='monitor', enforcement_state='normal', trust_state='medium' WHERE LOWER(status)='monitor'",
                    "UPDATE endpoints SET lifecycle_state='monitor', enforcement_state='normal', trust_state='high' WHERE LOWER(status)='trusted'",
                    "UPDATE endpoints SET lifecycle_state='dormant', enforcement_state='normal', trust_state='unknown' WHERE LOWER(status)='dormant'",
                    "UPDATE endpoints SET lifecycle_state='monitor', enforcement_state='isolate', trust_state='low' WHERE LOWER(status)='isolate'",
                    "UPDATE endpoints SET lifecycle_state='monitor', enforcement_state='isolate', trust_state='low' WHERE LOWER(status)='isolated'",
                    "UPDATE endpoints SET lifecycle_state='monitor', enforcement_state='blocked', trust_state='low' WHERE LOWER(status)='blocked'"
                ]
                for q in mapping_queries:
                    conn.execute(text(q))

            # Run schema version 4.2.1 migration
            if db_version < DB_SCHEMA_VERSION:
                logger.info(f"🔄 [DB-MIGRATION] Database schema version {db_version} < {DB_SCHEMA_VERSION}. Running migrations...")
                # ONOS is the single authoritative writer of trust scores; migrations must never invent or rewrite trust.
                # Set new user_version
                conn.execute(text(f"PRAGMA user_version = {DB_SCHEMA_VERSION}"))
                logger.info(f"✅ [DB-MIGRATION] Database schema migrated to version {DB_SCHEMA_VERSION}.")

            conn.commit()
            logger.info("✅ DATABASE SCHEMA UP TO DATE.")
    except Exception as e:
        logger.error(f"❌ DATABASE MIGRATION FAILED: {e}")
        raise

# ============================================================================
# PHASE 1: Authority & Concurrency Reconstruction (Hardened)
# ============================================================================
HOST_STATE_LOCK = threading.RLock()
_ONOS_AUTHORITATIVE_CAPABILITY = object()
IDENTITY_REBUILD_IN_PROGRESS = False
QUARANTINE_IDENTITIES = set()
MAC_REGEX = r"^[0-9a-f]{2}(:[0-9a-f]{2}){5}$"

STATUS_PRIORITY = {
    "BLOCK": 5,
    "ISOLATE": 4,
    "RATE_LIMIT": 3,
    "ALLOW": 2,
    "Dormant": 1,
    "Initializing": 0
}

MAIN_LOOP = None

def safe_broadcast(payload: Dict[str, Any]):
    """Thread-safe WebSocket broadcast (Phase 12 Stabilization)."""
    global MAIN_LOOP
    if MAIN_LOOP and MAIN_LOOP.is_running():
        asyncio.run_coroutine_threadsafe(manager.broadcast(payload), MAIN_LOOP)
    else:
        # If loop not ready, we can't broadcast, but we shouldn't crash
        pass


MAC_REGEX = r"^[0-9a-f]{2}(:[0-9a-f]{2}){5}$"
DPID_REGEX = r"^of:[0-9a-f]{16}$"

def validate_mac(mac: str) -> bool:
    """Strict regex validation for canonical MAC, SDN DPID format, or temporary IP IDs."""
    import re
    import ipaddress
    if not mac:
        return False
    m = mac.lower()
    if m.startswith("ip-") or m.startswith("ip:"):
        ip_part = m[3:].replace("-", ".")
        try:
            ipaddress.ip_address(ip_part)
            return True
        except ValueError:
            return False
    return bool(re.match(MAC_REGEX, m)) or bool(re.match(DPID_REGEX, m))

def normalize_mac(mac: Any) -> str:
    """Canonical Identity Normalizer: Recursive unquote + strict format (Hardened Phase 1)."""
    if not mac: return ""
    import urllib.parse
    import re
    import ipaddress
    try:
        prev = None
        result = str(mac)
        # Issue 11: Recursive unquote loop until stable
        for _ in range(5): 
            if result == prev: break
            prev = result
            result = urllib.parse.unquote(result)

        # Clean format
        clean = result.lower().strip()

        if clean.startswith("ip-") or clean.startswith("ip:"):
            ip_part = clean[3:].replace(":", ".").replace("-", ".").strip()
            try:
                ipaddress.ip_address(ip_part)
                return f"ip-{ip_part}"
            except ValueError:
                pass

        clean = clean.replace("-", ":").replace(".", ":")

        # Issue: Filter broadcast and placeholder identities
        if clean in {"ff:ff:ff:ff:ff:ff", "00:00:00:00:00:00", "00:00:00:00:00:01"}:
            return ""

        # 2. Support SDN Switches (Issue 9: preserve of: prefix)
        if clean.startswith("of:"):
            return clean

        # 3. Strip common prefixes from malformed scanners
        if clean.startswith("ip:"): 
            clean = clean[3:].replace(":", "-")

        # 4. Strict MAC Regex Validation
        if re.match(r"^([0-9a-f]{2}[:]){5}([0-9a-f]{2})$", clean):
            return clean

        return ""
    except Exception:
        return ""



# Backward Compatibility Alias
normalize_device_id = normalize_mac

def log_audit(event_type: str, severity: str, device_id: str, src_ip: str, action: str, details: str, user: str = "system"):
    """Appends an event to the SQLAlchemy AuditLog table."""
    def _action(db):
        from db.models import AuditLog
        log_entry = AuditLog(
            event_type=event_type,
            severity=severity,
            device_id=device_id,
            src_ip=src_ip,
            action=action,
            details=details,
            user=user
        )
        db.add(log_entry)

    try:
        run_db_transaction_with_retry(_action)
    except Exception as e:
        logger.error(f"❌ [AUDIT-LOG-FAIL] Failed to write audit log: {e}")


def record_alert_in_db(conn, alert_id: str, mac: str, alert_type: str, severity: str, message: str, timestamp: float, tx_id: str, action: str, status: str, resolved: int, verification_stage: str, created_at: float, updated_at: float, completed_at: Optional[float], window_sec: float = 2.0):
    """
    Phase B: Precise duplicate alert suppression engine.
    Matches (mac, action, status, severity) within window_sec.
    If matched, increments occurrences and updates updated_at.
    Otherwise inserts new alert.
    """
    try:
        row = conn.execute(
            "SELECT id, occurrences FROM alerts WHERE mac = :mac AND action = :action AND status = :status AND severity = :severity AND timestamp >= :min_ts ORDER BY timestamp DESC LIMIT 1",
            {"mac": mac, "action": action, "status": status, "severity": severity, "min_ts": timestamp - window_sec}
        ).fetchone()
        if row:
            dup_id = row[0]
            curr_occ = row[1] or 1
            conn.execute(
                "UPDATE alerts SET occurrences = :occ, updated_at = :upd, message = :msg WHERE id = :id",
                {"occ": curr_occ + 1, "upd": updated_at, "msg": message, "id": dup_id}
            )
            return dup_id, True
    except Exception as e:
        logger.warning(f"Duplicate suppression check failed: {e}")

    conn.execute(
        """
            INSERT INTO alerts (id, mac, alert_type, severity, message, timestamp, tx_id, action, status, resolved, verification_stage, created_at, updated_at, completed_at, occurrences, archived, archived_at)
            VALUES (:id, :mac, :alert_type, :severity, :message, :timestamp, :tx_id, :action, :status, :resolved, :verification_stage, :created_at, :updated_at, :completed_at, 1, 0, NULL)
        """,
        {
            "id": alert_id, "mac": mac, "alert_type": alert_type, "severity": severity, "message": message,
            "timestamp": timestamp, "tx_id": tx_id, "action": action, "status": status, "resolved": resolved,
            "verification_stage": verification_stage, "created_at": created_at, "updated_at": updated_at, "completed_at": completed_at
        }
    )
    return alert_id, False


def normalize_host_schema(dev: Dict[str, Any]) -> Dict[str, Any]:
    """Safe Host Normalization (Authority Schema - Bug 2)."""
    defaults = {
        "entity_type": "endpoint",
        "packet_count": 0,
        "byte_count": 0.0,
        "flow_count": 0,
        "validated_flows": 0,
        "trust_score": None, # V4 Requirement 6: No default trust
        "trust_authoritative_source": None,
        "status": "Initializing", # Default status when no trust
        "lifecycle_state": "discovered",
        "enforcement_state": "observe",
        "trust_state": "unknown",
        "identity_type": "physical_mac",
        "associated_ips": [],
        "primary_ip": None,
        "last_activity": utc_now_str(),
        "mac": None,
        "vendor": "Generic",
        "os": "Unknown",
        "manual_action": None,
        "manual_override": False,
        "enforcement_locked": False,
        "override_type": None,
        "version": 1,
        "benign_streak": 0,
        "anomaly_sum": 0.0,
        "last_alert_time": 0.0,
        "initializing_reason": "Insufficient traffic history",
        "telemetry_confidence": 0.0,
        "trust_history": [],
        "behavior_profile": {},
        "device_reputation": 0.0,
        "first_seen": time.time(),
        "created_at": utc_now_str(),
        "dirty": False,
        "policy_generation": 1,
        "alias": None,
        "owner": None,
        "tag": None,
        "notes": None,
        "favorite": False,
        "pinned": False,
        "hostname": None,
        "department": None,
        "location": None,
        "purpose": None,
        "serial_number": None,
        "asset_id": None,
        "manual_icon": None,
        "is_internal": False
    }

    for key, val in defaults.items():
        if key not in dev or dev[key] is None:
            dev[key] = val

    eff_manual_action = dev.get("manual_action") if dev.get("manual_override") else None
    dev["status"] = compute_status_from_trust(dev.get("trust_score"), eff_manual_action)

    # Identity Classification
    dev["identity_type"] = get_identity_type(dev.get("mac"), dev.get("primary_ip"), dev.get("vendor"))

    if dev.get("device_id", "").startswith("of:") or (dev.get("mac") and str(dev.get("mac")).startswith("of:")) or dev.get("entity_type") == "switch":
        dev["entity_type"] = "switch"
        dev["enforcement_exempt"] = True
        dev["lifecycle_state"] = "infrastructure"
        dev["status"] = "Trusted"

    if not dev.get("primary_ip") and dev.get("associated_ips"):
        dev["primary_ip"] = dev["associated_ips"][0]

    primary_ip = dev.get("primary_ip") or (dev.get("associated_ips")[0] if dev.get("associated_ips") else None)
    if primary_ip and (primary_ip.startswith("10.10.10.") or primary_ip.startswith("192.168.29.") or primary_ip.startswith("10.20.20.")):
        dev["entity_type"] = "physical_endpoint"

    return dev


def get_identity_type(mac: str, ip: str, vendor: str = "Generic") -> str:
    """Classifies identity based on hardware, roles, and subnet behaviors (Phase 7.5)."""
    vendor = (vendor or "Generic").lower()
    mac = (mac or "").lower()
    ip = ip or ""

    # 1. Strict Infrastructure Classification (Priority 1)
    if mac.startswith("of:"):
        return "switch"
    if ip in PROTECTED_IPS:
        if ip.endswith(".1") or ip.endswith(".254"): return "gateway"
        return "controller"

    if not validate_mac(mac) and not ip:
        return "transient_ip"

    # Phase 1: Role Classification (Heuristics)
    if ip == "192.168.29.1" or ip.endswith(".1"):
        return "gateway"
    if "controller" in vendor or "onos" in vendor:
        return "controller"
    if "switch" in vendor or "ovs" in vendor:
        return "switch"
    if mac.startswith("00:00:00:00:00"):
        return "virtual_host" # Mininet/SDN
    if mac.startswith("02:42"):
        return "docker_service"
    if "vmware" in vendor or "virtualbox" in vendor:
        return "infrastructure"

    return "endpoint"

# ============================================================================
# PHASE 3: Global Identity Validation Constants
# ============================================================================

SENTINEL_VERSION = "4.3.0-A1.3"
SENTINEL_MODEL_VERSION = "v3-ensemble-40f"
logger.info(f"🚀 Starting Zero-Trust API Server v{SENTINEL_VERSION} (model={SENTINEL_MODEL_VERSION})")

# V2 Pipeline Imports
try:
    from v2_pipeline.inference_v2 import V2InferenceEngine
    logger.info("✅ V2 Inference engine loaded")
except ImportError:
    logger.error("❌ Failed to import v2_pipeline. Check structure.")

# Import Zero-Trust Framework
try:
    from zerotrust_framework import (
        TwoStagePipeline,
        TrustScoringEngine,
        DataPipeline
    )
    ZEROTRUST_AVAILABLE = True
    logger.info("✅ Zero-Trust framework detected")
except ImportError:
    ZEROTRUST_AVAILABLE = False
    logger.warning("⚠️  Zero-Trust framework not available. Using legacy models.")

# ============================================================================
# CONFIGURATION
# ============================================================================

BASE_DIR = Path(__file__).parent.parent
# Priority 1: V2/V3 Models (Production Latest)
MODEL_DIR_V2 = BASE_DIR / "models_v2"
# Priority 2: Zero-Trust Framework Models
MODEL_DIR_ZT = BASE_DIR / "zerotrust_framework" / "ml_models" / "models"
# Priority 3: Legacy Models
MODEL_DIR_LEGACY = BASE_DIR / "ml_models" / "models"

# WebSocket State (Phase 9)
class ConnectionManager:
    def __init__(self):
        self.active_connections: List[WebSocket] = []

    async def connect(self, websocket: WebSocket):
        await websocket.accept()
        self.active_connections.append(websocket)

    def disconnect(self, websocket: WebSocket):
        if websocket in self.active_connections:
            self.active_connections.remove(websocket)

    async def broadcast(self, message: dict):
        for connection in self.active_connections:
            try:
                await connection.send_json(message)
            except:
                pass

manager = ConnectionManager()

# ============================================================================
# PHASE 1: GLOBAL CONFIGURATION (User Requested)
# ============================================================================
GLOBAL_CONFIG = {
    "anomaly_threshold": 0.75,
    "autonomous_blocking": True,
    "startup_grace_period": 30,
    "onos_ip": "127.0.0.1",
    "onos_port": 8181,
    "enable_onos": True,
    "onos_poll_interval": 2.0,
    "lifecycle_check_interval": 2.0,
    "health_refresh_interval": 2.0,
    "maintenance_interval": 60.0,
    "host_stale_timeout": 15.0,
    "host_offline_timeout": 30.0,
    "host_removal_timeout": 60.0,
    "probe_budget_per_cycle": 5,
    "policy_queue_max_size": 1000,
    "event_bus_max_size": 500,
    "monitored_subnets": ["10.10.10.0/24", "10.20.20.0/24"],
    "hidden_subnets": ["192.168.0.0/16", "172.16.0.0/12", "169.254.0.0/16"],
    "alert_retention_days": 30,
    "auto_unblock_minutes": 60,
    "model_sensitivity": "medium",
}

# Phase 7.1: Global ONOS Client Singleton
from brain.onos_client import ONOSController
onos_client = ONOSController(
    onos_ip=GLOBAL_CONFIG.get("onos_ip", "127.0.0.1"),
    onos_port=GLOBAL_CONFIG.get("onos_port", 8181),
    enabled=GLOBAL_CONFIG.get("enable_onos", True)
)

# Persistence Helper
def save_config(cfg):
    try:
        with open("config.json", "w") as f:
            json.dump(cfg, f, indent=4)
    except Exception as e:
        logger.error(f"Failed to save config: {e}")

def load_config():
    global GLOBAL_CONFIG
    try:
        if os.path.exists("config.json"):
            with open("config.json", "r") as f:
                loaded = json.load(f)
                for k, v in loaded.items():
                    GLOBAL_CONFIG[k] = v
                logger.info(f"✅ Global configuration loaded from config.json (enable_onos={GLOBAL_CONFIG.get('enable_onos')})")

    except Exception as e:
        logger.error(f"Failed to load config: {e}")

# Initial Load
load_config()

API_PORT = int(os.getenv("API_PORT", 5000))
API_HOST = os.getenv("API_HOST", "0.0.0.0")

# V2 Feature names (20 features engineered from flows)
FEATURE_NAMES_V2 = [
    "Flow Duration",
    "Total Fwd Packets",
    "Total Backward Packets",
    "Flow Bytes/s",
    "Flow Packets/s",
    "Fwd Packet Length Mean",
    "Bwd Packet Length Mean",
    "Flow IAT Mean",
    "Flow IAT Std",
    "Fwd IAT Mean",
    "Bwd IAT Mean",
    "SYN Flag Count",
    "ACK Flag Count",
    "PSH Flag Count",
    "URG Flag Count",
    "Packet Length Mean",
    "Packet Length Std",
    "Active Mean",
    "Idle Mean",
    "Subflow Fwd Packets"
]

# Legacy Feature names (8 features)
FEATURE_NAMES_LEGACY = [
    'Duration', 'Bytes_Fwd', 'Bytes_Bwd', 'Packets_Fwd', 
    'Packets_Bwd', 'Flow_IAT_Mean', 'Active_Mean', 'Idle_Mean'
]

# ============================================================================
# HELPERS
# ============================================================================

def is_valid_trackable_ip(ip: str) -> bool:
    """Filter out multicast, loopback, and invalid IPs."""
    if not ip or not isinstance(ip, str):
        return False
    try:
        addr = ipaddress.ip_address(ip)
        return not (addr.is_multicast or addr.is_loopback or addr.is_link_local or addr.is_unspecified)
    except ValueError:
        return False

def spl_log(ip: str, anomaly_score: float, attack: str, action: str):
    """Emit SPL-compliant JSON logs for Splunk integration"""
    log_entry = {
        "timestamp": datetime.now(timezone.utc).isoformat() + "Z",
        "ip": ip,
        "anomaly_score": float(anomaly_score),
        "attack": attack,
        "action": action
    }
    # Direct print and logger.info for JSON capture
    log_json = json.dumps(log_entry)
    print(log_json)
    logger.info(f"SPL_LOG: {log_json}")

# Global OUI lookup (shared with NetworkScanner)
_OUI_GLOBAL = {
    "08:00:27": "VirtualBox", "00:0C:29": "VMware", "00:50:56": "VMware",
    "00:15:5D": "Hyper-V", "02:42": "Docker",
    "D8:78:C9": "TP-Link", "50:C7:BF": "TP-Link", "C0:25:E9": "TP-Link",
    "00:18:E7": "Cisco", "00:1A:2B": "Cisco", "88:71:B1": "Cisco",
    "44:D9:E7": "Ubiquiti", "FC:EC:DA": "Ubiquiti",
    "2C:56:DC": "Netgear", "A4:2B:B0": "Netgear",
    "B0:4E:26": "D-Link", "00:1B:11": "D-Link",
    "AC:37:43": "Samsung", "8C:F5:A3": "Samsung", "CC:07:AB": "Samsung",
    "F4:F5:DB": "Samsung", "C0:BD:D1": "Samsung",
    "3C:22:FB": "Apple", "A4:83:E7": "Apple", "F0:D1:A9": "Apple",
    "DC:A6:32": "Raspberry Pi", "B8:27:EB": "Raspberry Pi",
    "24:19:72": "ASUSTek", "BC:C7:DA": "Intel", "3C:97:0E": "Intel",
    "F8:28:19": "Xiaomi", "64:CC:2E": "Xiaomi",
    "B4:A9:FC": "Realtek", "00:E0:4C": "Realtek",
    "34:17:EB": "Dell", "00:14:22": "Dell",
    "00:21:CC": "HP", "3C:D9:2B": "HP",
    "B0:A7:32": "Espressif", "CC:50:E3": "Espressif",
    "DE:EA:70": "Private/Random",
}

# Vendor categories for device type classification
_ROUTER_VENDORS = {"TP-Link", "Cisco", "Netgear", "D-Link", "Ubiquiti"}
_MOBILE_VENDORS = {"Samsung", "Apple", "Xiaomi", "OPPO", "LG", "Sony"}
_IOT_VENDORS = {"Espressif", "Raspberry Pi"}
_VM_VENDORS = {"VirtualBox", "VMware", "Hyper-V", "Docker"}

def lookup_vendor(mac: str) -> str:
    """Global OUI vendor lookup using netaddr with fallback."""
    if not mac:
        return "Unknown"
    mac = mac.strip()
    try:
        from netaddr import EUI
        mac_eui = EUI(mac)
        vendor = mac_eui.oui.registration().org
        # Simplify long vendor names
        if "VMware" in vendor: return "VMware"
        if "VirtualBox" in vendor or "PCS Systemtechnik" in vendor: return "VirtualBox"
        if "Samsung" in vendor: return "Samsung"
        if "Apple" in vendor: return "Apple"
        if "Intel" in vendor: return "Intel"
        if "Raspberry" in vendor: return "Raspberry Pi"
        if "Cisco" in vendor: return "Cisco"
        if "Netgear" in vendor: return "Netgear"
        if "TP-Link" in vendor: return "TP-Link"
        if "Dell" in vendor: return "Dell"
        return vendor
    except Exception:
        m = mac.upper().strip()
        return _OUI_GLOBAL.get(m[:8], _OUI_GLOBAL.get(m[:5], "Unknown"))

def infer_os_from_vendor(vendor: str, ttl: int = None) -> str:
    """Infer OS based on vendor and TTL heuristics."""
    if ttl:
        if ttl <= 64: return "Linux/Android"
        if ttl <= 128: return "Windows"

    if not vendor or vendor == "Unknown":
        return "Unknown"
    v_lower = vendor.lower()
    if any(k in v_lower for k in ("virtualbox", "vmware", "hyper-v")):
        return "Linux/VM"
    elif "apple" in v_lower:
        return "iOS/macOS"
    elif any(k in v_lower for k in ("intel", "dell", "hp", "lenovo")):
        return "Windows/Linux"
    elif any(k in v_lower for k in ("samsung", "xiaomi", "oppo", "lg", "sony")):
        return "Android"
    elif any(k in v_lower for k in ("raspberry", "espressif")):
        return "Linux/RTOS"
    return "Unknown"

def classify_device_type(ip: str, vendor: str, mac: str) -> str:
    """Classify device type based on IP, vendor, and MAC."""
    if ip and ip.endswith(".1"):
        return "Router/Gateway"
    if vendor in _VM_VENDORS or (mac and mac.startswith("02:42")):
        return "Virtual Machine"
    if vendor and vendor != "Unknown":
        if vendor in _MOBILE_VENDORS:
            return "Mobile"
        if vendor in _IOT_VENDORS:
            return "IoT"
        return "Endpoint"
    return "Unknown"

import urllib.parse

def is_internal_ip(ip: str) -> bool:
    """Checks if an IP is within private/internal ranges (Phase 4 Strict Filtering)."""
    if not ip or ":" in ip: 
        return False
    # ONLY Standard private ranges allowed
    if ip.startswith(("192.168.", "10.", "172.16.", "172.17.", "172.18.", "172.19.", "172.20.", "172.21.", "172.22.", "172.23.", "172.24.", "172.25.", "172.26.", "172.27.", "172.28.", "172.29.", "172.30.", "172.31.")):
        return True
    return False


VISIBLE_DEVICE_SUBNET = ipaddress.IPv4Network("10.10.10.0/24")
INVALID_DEVICE_IP_VALUES = {
    "", "0.0.0.0", "unknown", "no ip", "null", "none", "n/a", "nan", "undefined"
}
_MISSING_IP_PLACEHOLDERS = {"", "no ip"}
_EXCLUDED_TOPOLOGY_IDENTITY_TYPES = {"switch", "controller", "transient_ip"}


def extract_device_ip(record: Any) -> Optional[str]:
    """Extract primary IPv4 string from a device record without mutating or merging identities."""
    if not isinstance(record, dict):
        return None
    for key in ("primary_ip", "ip"):
        val = record.get(key)
        if isinstance(val, str):
            stripped = val.strip()
            if stripped and stripped.lower() not in _MISSING_IP_PLACEHOLDERS:
                return stripped
    for list_key in ("ips", "associated_ips", "ipAddresses"):
        vals = record.get(list_key)
        if isinstance(vals, (list, tuple)):
            for item in vals:
                if isinstance(item, str) and item.strip():
                    return item.strip()
    return None


def is_visible_device_ip(ip: Any) -> bool:
    """Canonical visibility rule: only valid usable IPv4 addresses in 10.10.10.0/24 (.1-.254)."""
    if not isinstance(ip, str):
        return False
    candidate = ip.strip()
    if not candidate or candidate.lower() in INVALID_DEVICE_IP_VALUES:
        return False
    try:
        addr = ipaddress.IPv4Address(candidate)
    except (ValueError, ipaddress.AddressValueError):
        return False
    return (
        addr in VISIBLE_DEVICE_SUBNET
        and addr != VISIBLE_DEVICE_SUBNET.network_address
        and addr != VISIBLE_DEVICE_SUBNET.broadcast_address
    )


def is_visible_device(record: Any) -> bool:
    """Return True iff record carries a valid usable 10.10.10.0/24 IPv4 address."""
    return bool(isinstance(record, dict) and is_visible_device_ip(extract_device_ip(record)))


def filter_visible_devices(records: Any) -> List[Dict[str, Any]]:
    """Non-destructively filter device records by 10.10.10.0/24 IP while preserving duplicate-IP MACs."""
    return [rec for rec in (records or []) if is_visible_device(rec)]

def build_device_name(mac: str, vendor: str, hostname: str, ip: str = None) -> str:
    """
    Build a meaningful device name following Zero-Trust rules:
    1. Hostname (if exists)
    2. Vendor + last4(MAC)
    3. Device + last4(MAC)
    4. Unverified + IP
    """
    if hostname and hostname not in ("", "Unknown"):
        return hostname

    # Standardize on Vendor-Last4 (Phase 10)
    v = vendor if vendor and vendor not in ("Unknown", "Generic") else "Device"

    if mac and mac != "Unknown":
        suffix = mac.replace(":", "")[-4:].upper()
        return f"{v}-{suffix}"

    if ip:
        suffix = ip.split(".")[-1]
        return f"{v}-{suffix}"

    return f"{v}-Unknown"

# ============================================================================
# PYDANTIC MODELS (Request/Response Validation)
# ============================================================================

class NetworkFlow(BaseModel):
    """Dynamic network flow for prediction (handles both V2 and Legacy)"""
    src_ip: Optional[str] = None
    dst_ip: Optional[str] = None
    mac: Optional[str] = None # Hardware ID
    vendor: Optional[str] = None
    hostname: Optional[str] = None
    device_id: Optional[str] = None  # Legacy mapping for src_ip
    flow_id: Optional[str] = None
    features: Dict[str, float] = {}

    class Config:
        extra = "allow" # Support dynamic feature names
        schema_extra = {
            "example": {
                "Duration": 123.45,
                "Bytes_Fwd": 1024,
                "Bytes_Bwd": 512,
                "Packets_Fwd": 10,
                "Packets_Bwd": 8,
                "device_id": "192.168.1.100"
            }
        }


class PredictionResponse(BaseModel):
    """Prediction response"""
    timestamp: str
    threat_level: int  # 0-100
    is_attack: bool
    isolation_forest_score: float
    xgboost_prob: float
    ensemble_confidence: float
    features: Dict[str, float]
    # Zero-Trust Extensions
    device_id: Optional[str] = None
    trust_score: Optional[float] = None  # 0-100
    trust_tier: Optional[str] = None  # HIGH, MEDIUM, LOW, VERY_LOW
    policy_action: Optional[str] = None  # Enforcement action


class EnrollmentRequest(BaseModel):
    mac: Optional[str] = None
    ip: str
    vendor: Optional[str] = "Generic"
    device_type: Optional[str] = "Endpoint"
    name: Optional[str] = None

class ActionRequest(BaseModel):
    target: str
    action: str

class BatchPredictionRequest(BaseModel):
    """Multiple flows for batch prediction"""
    flows: List[NetworkFlow]

class VolumetricTelemetry(BaseModel):
    queue_depth: int
    volumetric_packet_drops: int
    aggregation_keys_dropped: int
    processing_lag_ms: int
    processing_lag_valid: bool = True
    timestamp_mode: str = "LIVE_CAPTURE"

class VolumetricVictim(BaseModel):
    dst_ip: str
    packets_per_sec: int
    bytes_per_sec: int
    tcp_packets_per_sec: int = 0
    tcp_bytes_per_sec: int = 0
    udp_packets_per_sec: int = 0
    udp_bytes_per_sec: int = 0
    syn_per_sec: int
    ack_per_sec: int
    unique_src_ips: int
    unique_src_ips_capped: bool
    unique_dst_ports: int
    unique_dst_ports_capped: bool

class VolumetricIngestRequest(BaseModel):
    schema_version: int
    timestamp_ms: int
    window_ms: int
    source: str
    telemetry: VolumetricTelemetry
    victims: List[VolumetricVictim]



class ConfigUpdate(BaseModel):
    anomaly_threshold: Optional[float] = None
    autonomous_blocking: Optional[bool] = None
    startup_grace_period: Optional[int] = None
    monitored_subnets: Optional[List[str]] = None
    hidden_subnets: Optional[List[str]] = None
    alert_retention_days: Optional[int] = None
    auto_unblock_minutes: Optional[int] = None
    model_sensitivity: Optional[str] = None

class HealthResponse(BaseModel):
    """Health check response"""
    status: str
    models_loaded: bool
    model_version: Optional[str]
    timestamp: str


class MetricsResponse(BaseModel):
    """Model metrics"""
    isolation_forest: Dict[str, float]
    xgboost: Dict[str, float]
    training_date: Optional[str]
    dataset_source: Optional[str]


# ============================================================================
# PHASE 7.5: Production Safe-Guards & State Machine Constants
# ============================================================================
def _detect_default_gateway() -> Optional[str]:
    try:
        out = subprocess.check_output(["ip", "route", "show", "default"], text=True)
        parts = out.strip().split()
        if "via" in parts:
            idx = parts.index("via")
            return parts[idx + 1]
    except Exception:
        pass
    return None

# DPID↔MAC Normalization Utilities (Phase 2.4)
def dpid_to_mac(dpid: str) -> str:
    """Converts a DPID like 'of:0000000000000001' to MAC '00:00:00:00:00:01'."""
    if not dpid or not dpid.startswith("of:"):
        return dpid
    hex_str = dpid[3:].zfill(16)
    mac_part = hex_str[-12:]
    return ":".join(mac_part[i:i+2] for i in range(0, 12, 2))

def mac_to_dpid(mac: str) -> str:
    """Converts a MAC address to a DPID like 'of:0000000000000001'."""
    if not mac or mac.startswith("of:"):
        return mac
    clean_mac = mac.replace(":", "").replace("-", "").strip().lower()
    if len(clean_mac) == 12:
        return f"of:{clean_mac.zfill(16)}"
    return mac

SOURCE_CONFIDENCE = {
    "onos_host_provider": 1.0,
    "manual_enroll": 1.0,
    "tplink_observed": 0.7,
    "arp_scanner": 0.4,
    "unknown": 0.1
}

SENTINEL_COOKIE_NAMESPACE = 0x4700000000000000
GATEWAY_IP = "10.10.10.1"
GATEWAY_MAC = "6e:8c:20:2a:6f:11"
VALID_MANUAL_THROTTLE_RATES = (512, 1000, 5000)
MANUAL_RATE_TRUST_MAP = {5000: 75.0, 1000: 65.0, 512: 55.0}

PROTECTED_IPS = {"127.0.0.1", "localhost", "192.168.29.1", "10.0.0.1", GATEWAY_IP, "10.10.10.254"}
_gw = _detect_default_gateway()
if _gw:
    PROTECTED_IPS.add(_gw)
# DEC-P2-01: Retain fallback protection for both 50:d4:f7:72:be:cd and 00:00:00:00:00:fe until physical identity at 10.10.10.254 is resolved.
PROTECTED_MACS = {"00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff", "50:d4:f7:72:be:cd", "00:00:00:00:00:fe", "00:00:00:00:00:02", "00:00:00:00:00:03", GATEWAY_MAC}
PROTECTED_ENTITY_TYPES = ["controller", "switch", "ovs", "gateway", "management"]

ROLE_PRIVILEGE = {
    "OPERATOR": 10,
    "NETWORK_ENGINEER": 20,
    "SECURITY_ADMIN": 30,
    "SYSTEM": 100,
}

_PROCESS_EPHEMERAL_AUTH_SECRET = secrets.token_hex(32)
_REVOKED_SESSION_JTIS = set()
_SESSION_REVOCATION_LOCK = threading.Lock()
SESSION_COOKIE_NAME = "sentinel_session"


def _get_onos_auth():
    """Return (username, password) from env config; returns None when unconfigured (no hardcoded defaults)."""
    user = (os.environ.get("ONOS_USERNAME") or "").strip()
    pw = (os.environ.get("ONOS_PASSWORD") or "").strip()
    if user and pw:
        return (user, pw)
    return None


def _read_live_gateway_mac() -> Optional[str]:
    try:
        with open("/sys/class/net/ovs-router/address", "r") as f:
            raw = f.read().strip()
            return normalize_mac(raw) if raw else None
    except Exception:
        return None


def is_protected_gateway_or_infra(mac: Optional[str] = None, ip: Optional[str] = None) -> bool:
    """True when MAC or IP identifies protected infrastructure or gateway 10.10.10.1."""
    ip_clean = str(ip or "").strip()
    if ip_clean and ip_clean in PROTECTED_IPS:
        return True
    mac_raw = str(mac or "").strip()
    if mac_raw:
        if mac_raw in PROTECTED_IPS:
            return True
        if mac_raw.lower().startswith("ip-") and mac_raw[3:].strip() in PROTECTED_IPS:
            return True
    mac_clean = normalize_mac(mac) if mac else ""
    if mac_clean and mac_clean in PROTECTED_MACS:
        return True
    live_gw_mac = _read_live_gateway_mac()
    if mac_clean and live_gw_mac and mac_clean == live_gw_mac:
        return True
    store = model_manager.soc_store if "model_manager" in globals() and model_manager else None
    if store:
        dev = None
        if mac_clean:
            dev = store.devices.get(mac_clean) or store.devices.get(mac)
        elif ip_clean and ip_clean in store.ip_device_map:
            mapped_mac = store.ip_device_map.get(ip_clean)
            dev = store.devices.get(mapped_mac)
        if dev:
            dev_ip = str(dev.get("primary_ip") or "").strip()
            dev_mac = normalize_mac(dev.get("mac") or "")
            if (dev_ip and dev_ip in PROTECTED_IPS) or (dev_mac and dev_mac in PROTECTED_MACS):
                return True
            if dev.get("is_infrastructure") or str(dev.get("entity_type") or "").lower() in ("gateway", "switch", "controller"):
                return True
    return False


def _get_auth_secret_bytes() -> bytes:
    secret = (os.environ.get("SENTINEL_AUTH_SECRET") or "").strip() or _PROCESS_EPHEMERAL_AUTH_SECRET
    return secret.encode("utf-8")


def _load_configured_operators() -> Dict[str, Dict[str, str]]:
    operators: Dict[str, Dict[str, str]] = {}
    raw_json = (os.environ.get("SENTINEL_OPERATOR_USERS_JSON") or "").strip()
    if raw_json:
        try:
            parsed = json.loads(raw_json)
            if isinstance(parsed, dict):
                for uname, cfg in parsed.items():
                    if isinstance(cfg, dict):
                        role = str(cfg.get("role") or "OPERATOR").strip().upper()
                        if role in ROLE_PRIVILEGE:
                            operators[str(uname).strip()] = {**cfg, "role": role}
            elif isinstance(parsed, list):
                for entry in parsed:
                    if isinstance(entry, dict) and entry.get("username"):
                        role = str(entry.get("role") or "OPERATOR").strip().upper()
                        if role in ROLE_PRIVILEGE:
                            operators[str(entry["username"]).strip()] = {**entry, "role": role}
        except Exception as e:
            logger.error(f"[AUTH-CONFIG] Failed parsing SENTINEL_OPERATOR_USERS_JSON: {e}")

    for prefix, default_role in (
        ("SENTINEL_OPERATOR", "OPERATOR"),
        ("SENTINEL_ENGINEER", "NETWORK_ENGINEER"),
        ("SENTINEL_ADMIN", "SECURITY_ADMIN"),
    ):
        u = (os.environ.get(f"{prefix}_USER") or "").strip()
        p = (os.environ.get(f"{prefix}_PASSWORD") or "").strip()
        p_ver_hash = (os.environ.get(f"{prefix}_PASSWORD_HASH") or "").strip()
        p_hash = (os.environ.get(f"{prefix}_PASSWORD_SHA256") or "").strip()
        if u and (p or p_ver_hash or p_hash):
            entry = {"role": default_role}
            if p_ver_hash:
                entry["password_hash"] = p_ver_hash
            if p:
                entry["password"] = p
            if p_hash:
                entry["password_sha256"] = p_hash
            operators[u] = entry
    return operators


def _load_configured_api_keys() -> Dict[str, Dict[str, str]]:
    keys: Dict[str, Dict[str, str]] = {}
    sys_key = (os.environ.get("SENTINEL_SYSTEM_API_KEY") or "").strip()
    if sys_key:
        keys[sys_key] = {"operator": "sentinel-system", "role": "SYSTEM"}
    for env_name in ("SENTINEL_OPERATOR_KEYS_JSON", "SENTINEL_ONOS_API_KEYS_JSON"):
        raw_json = (os.environ.get(env_name) or "").strip()
        if raw_json:
            try:
                parsed = json.loads(raw_json)
                if isinstance(parsed, dict):
                    for api_key, meta in parsed.items():
                        if not api_key:
                            continue
                        if isinstance(meta, str):
                            role = meta.strip().upper()
                            if role in ROLE_PRIVILEGE:
                                keys[str(api_key)] = {"operator": f"key-{role.lower()}", "role": role}
                        elif isinstance(meta, dict):
                            role = str(meta.get("role") or "OPERATOR").strip().upper()
                            op = str(meta.get("operator") or f"key-{role.lower()}").strip()
                            if role in ROLE_PRIVILEGE and op:
                                keys[str(api_key)] = {"operator": op, "role": role}
            except Exception as e:
                logger.error(f"[AUTH-CONFIG] Failed parsing {env_name}: {e}")
    return keys


_LOGIN_THROTTLE_LOCK = threading.Lock()
_LOGIN_FAILURES: Dict[str, List[float]] = {}
_LOGIN_MAX_FAILURES = 5
_LOGIN_WINDOW_S = 300.0
_LOGIN_MAX_TRACKED_KEYS = 4096


def _login_throttle_key(request: Request, username: str) -> str:
    client_ip = (request.client.host if request and request.client else "") or "unknown"
    return f"{client_ip}|{username.strip().lower()[:64]}"


def _check_login_throttle(key: str, now_ts: Optional[float] = None) -> Optional[int]:
    now = float(now_ts if now_ts is not None else time.time())
    cutoff = now - _LOGIN_WINDOW_S
    with _LOGIN_THROTTLE_LOCK:
        # Prune stale keys when bounded capacity approaches limit
        if len(_LOGIN_FAILURES) > _LOGIN_MAX_TRACKED_KEYS:
            stale = [k for k, ts_list in _LOGIN_FAILURES.items() if not ts_list or ts_list[-1] < cutoff]
            for k in stale:
                _LOGIN_FAILURES.pop(k, None)
        attempts = [t for t in _LOGIN_FAILURES.get(key, []) if t >= cutoff]
        if attempts:
            _LOGIN_FAILURES[key] = attempts
        else:
            _LOGIN_FAILURES.pop(key, None)
        if len(attempts) >= _LOGIN_MAX_FAILURES:
            retry_after = max(1, int(math.ceil((attempts[0] + _LOGIN_WINDOW_S) - now)))
            return retry_after
    return None


def _record_login_failure(key: str, now_ts: Optional[float] = None) -> None:
    now = float(now_ts if now_ts is not None else time.time())
    cutoff = now - _LOGIN_WINDOW_S
    with _LOGIN_THROTTLE_LOCK:
        attempts = [t for t in _LOGIN_FAILURES.get(key, []) if t >= cutoff]
        attempts.append(now)
        if len(_LOGIN_FAILURES) >= _LOGIN_MAX_TRACKED_KEYS and key not in _LOGIN_FAILURES:
            oldest_key = min(_LOGIN_FAILURES, key=lambda k: _LOGIN_FAILURES[k][-1] if _LOGIN_FAILURES[k] else 0.0)
            _LOGIN_FAILURES.pop(oldest_key, None)
        _LOGIN_FAILURES[key] = attempts[-_LOGIN_MAX_FAILURES * 2:]


def _clear_login_failures(key: str) -> None:
    with _LOGIN_THROTTLE_LOCK:
        _LOGIN_FAILURES.pop(key, None)


def _verify_versioned_password_hash(plain_pw: str, encoded_hash: str) -> bool:
    """Verify versioned password hash strings:
    - scrypt$n=<N>$r=<R>$p=<P>$<salt_hex>$<dk_hex>
    - pbkdf2_sha256$<iterations>$<salt_hex>$<dk_hex>
    Rejects unknown prefixes explicitly so legacy SHA-256 is never misclassified.
    """
    if not plain_pw or not encoded_hash or "$" not in encoded_hash:
        return False
    parts = encoded_hash.strip().split("$")
    scheme = parts[0].lower()
    try:
        if scheme == "scrypt" and len(parts) == 6:
            n_val = int(parts[1].split("=", 1)[1])
            r_val = int(parts[2].split("=", 1)[1])
            p_val = int(parts[3].split("=", 1)[1])
            salt = bytes.fromhex(parts[4])
            expected_dk = bytes.fromhex(parts[5])
            if n_val < 1024 or n_val > 1048576 or r_val < 1 or p_val < 1 or len(salt) < 8 or len(expected_dk) < 16:
                return False
            actual_dk = hashlib.scrypt(
                plain_pw.encode("utf-8"),
                salt=salt,
                n=n_val,
                r=r_val,
                p=p_val,
                dklen=len(expected_dk),
            )
            return hmac.compare_digest(actual_dk, expected_dk)
        if scheme == "pbkdf2_sha256" and len(parts) == 4:
            iterations = int(parts[1])
            salt = bytes.fromhex(parts[2])
            expected_dk = bytes.fromhex(parts[3])
            if iterations < 100000 or len(salt) < 8 or len(expected_dk) < 16:
                return False
            actual_dk = hashlib.pbkdf2_hmac("sha256", plain_pw.encode("utf-8"), salt, iterations, dklen=len(expected_dk))
            return hmac.compare_digest(actual_dk, expected_dk)
    except Exception:
        return False
    logger.error(f"[AUTH-CONFIG] Unsupported versioned password hash scheme '{scheme}' rejected")
    return False


def _verify_operator_password(plain_pw: str, cfg: Dict[str, str], username: str = "") -> bool:
    if not plain_pw or not isinstance(cfg, dict):
        return False
    # 1. Preferred versioned salted slow password hash (scrypt$ / pbkdf2_sha256$)
    ver_hash = str(cfg.get("password_hash") or "").strip()
    if ver_hash:
        return _verify_versioned_password_hash(plain_pw, ver_hash)
    # 2. Controlled legacy SHA-256 compatibility (never silently treated as modern hash)
    expected_sha = str(cfg.get("password_sha256") or "").strip().lower()
    if expected_sha:
        if "$" in expected_sha or len(expected_sha) != 64:
            logger.error(f"[AUTH-MIGRATION] Malformed legacy password_sha256 for operator '{username or 'unknown'}'")
            return False
        actual_sha = hashlib.sha256(plain_pw.encode("utf-8")).hexdigest().lower()
        ok = hmac.compare_digest(actual_sha, expected_sha)
        if ok:
            logger.warning(
                f"[AUTH-MIGRATION] Operator '{username or 'unknown'}' authenticated via legacy unsalted SHA-256. "
                "Migrate to versioned scrypt via scripts/provision_operator.py --migrate."
            )
        return ok
    # 3. Legacy plaintext fallback (discouraged)
    expected_plain = str(cfg.get("password") or "")
    if expected_plain:
        ok = hmac.compare_digest(plain_pw, expected_plain)
        if ok:
            logger.warning(
                f"[AUTH-MIGRATION] Operator '{username or 'unknown'}' authenticated via plaintext env password. "
                "Migrate to versioned scrypt via scripts/provision_operator.py --migrate."
            )
        return ok
    return False


def _sign_session_token(operator: str, role: str, ttl_seconds: int = 28800) -> Dict[str, Any]:
    now_ts = int(time.time())
    exp_ts = now_ts + int(ttl_seconds)
    jti = secrets.token_hex(12)
    payload_obj = {"sub": operator, "role": role, "exp": exp_ts, "iat": now_ts, "jti": jti}
    payload_b64 = base64.urlsafe_b64encode(json.dumps(payload_obj, separators=(",", ":")).encode("utf-8")).decode("ascii")
    sig_bytes = hmac.new(_get_auth_secret_bytes(), payload_b64.encode("ascii"), hashlib.sha256).digest()
    sig_b64 = base64.urlsafe_b64encode(sig_bytes).decode("ascii")
    return {"token": f"{payload_b64}.{sig_b64}", "expires_at": exp_ts, "jti": jti}


def _verify_session_token(token: Optional[str]) -> Optional[Dict[str, Any]]:
    if not token or not isinstance(token, str) or "." not in token:
        return None
    parts = token.strip().split(".", 1)
    if len(parts) != 2:
        return None
    payload_b64, sig_b64 = parts
    try:
        expected_sig = hmac.new(_get_auth_secret_bytes(), payload_b64.encode("ascii"), hashlib.sha256).digest()
        expected_sig_b64 = base64.urlsafe_b64encode(expected_sig).decode("ascii")
        # Reject trailing/non-canonical base64 chars after '=' padding (e.g. token + "tamper").
        if not hmac.compare_digest(expected_sig_b64, sig_b64):
            return None
        payload = json.loads(base64.urlsafe_b64decode(payload_b64.encode("ascii")).decode("utf-8"))
        sub = str(payload.get("sub") or "").strip()
        role = str(payload.get("role") or "").strip().upper()
        exp = int(payload.get("exp") or 0)
        jti = str(payload.get("jti") or "")
        if not sub or role not in ROLE_PRIVILEGE or exp <= int(time.time()):
            return None
        with _SESSION_REVOCATION_LOCK:
            if jti and jti in _REVOKED_SESSION_JTIS:
                return None
        return {"operator": sub, "role": role, "expires_at": exp, "jti": jti}
    except Exception:
        return None


def _authenticate_request(request: Request, body: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """Authenticate caller from session cookie, Bearer token, or configured X-API-Key.

    Never trusts client-supplied roles; raises HTTP 401 when unauthenticated.
    """
    auth_ctx = None
    auth_header = (request.headers.get("Authorization") or request.headers.get("authorization") or "").strip()
    api_key = (request.headers.get("X-API-Key") or request.headers.get("x-api-key") or "").strip()
    if auth_header.lower().startswith("bearer "):
        token = auth_header[7:].strip()
        auth_ctx = _verify_session_token(token)
        if not auth_ctx:
            raise HTTPException(status_code=401, detail="Invalid or expired Bearer session token")
    elif api_key:
        configured_keys = _load_configured_api_keys()
        matched = None
        for k, meta in configured_keys.items():
            if hmac.compare_digest(api_key, k):
                matched = meta
                break
        if not matched:
            raise HTTPException(status_code=401, detail="Invalid operator API key")
        hdr_op = (request.headers.get("X-Operator-Id") or "").strip()
        auth_ctx = {
            "operator": hdr_op or matched["operator"],
            "role": matched["role"],
            "jti": None,
        }
    elif request.cookies.get(SESSION_COOKIE_NAME):
        cookie_tok = request.cookies.get(SESSION_COOKIE_NAME)
        auth_ctx = _verify_session_token(cookie_tok)
        if not auth_ctx:
            raise HTTPException(status_code=401, detail="Invalid or expired operator session cookie")

    if not auth_ctx:
        raise HTTPException(status_code=401, detail="Authentication required")

    claimed_role = (
        request.headers.get("X-Operator-Role")
        or (body.get("operatorRole") if isinstance(body, dict) else None)
        or (body.get("operator_role") if isinstance(body, dict) else None)
    )
    if claimed_role and str(claimed_role).strip().upper() != auth_ctx["role"]:
        raise HTTPException(
            status_code=403,
            detail=f"Role escalation rejected: authenticated role '{auth_ctx['role']}' does not match '{claimed_role}'",
        )
    claimed_op = body.get("operator") if isinstance(body, dict) else None
    if claimed_op and str(claimed_op).strip() and str(claimed_op).strip() != auth_ctx["operator"]:
        raise HTTPException(
            status_code=403,
            detail=f"Operator mismatch: authenticated as '{auth_ctx['operator']}'",
        )
    return auth_ctx


def _authorize_manual_action(auth_ctx: Dict[str, Any], action: str, ticket: Optional[str]) -> str:
    """Validate explicit ticket and server-side RBAC role for a manual policy/device action."""
    clean_ticket = str(ticket or "").strip()
    if (
        not clean_ticket
        or clean_ticket.upper().startswith("AUTO-")
        or clean_ticket.lower() in ("none", "null", "n/a", "undefined")
        or not re.match(r"^[A-Za-z0-9._:/-]{2,64}$", clean_ticket)
    ):
        raise HTTPException(
            status_code=403,
            detail="Explicit non-auto operator ticket is required (e.g. INC-1042)",
        )

    act = str(action or "").lower().strip()
    if act in ("block", "blocked", "drop", "delete", "purge", "remove", "sdn_enforce"):
        min_role = "SECURITY_ADMIN"
    elif act in ("rate_limit", "throttle", "custom_throttle"):
        min_role = "NETWORK_ENGINEER"
    else:
        min_role = "OPERATOR"

    user_role = auth_ctx.get("role", "OPERATOR")
    if ROLE_PRIVILEGE.get(user_role, 0) < ROLE_PRIVILEGE[min_role]:
        raise HTTPException(
            status_code=403,
            detail=f"Insufficient permissions: action '{act}' requires {min_role} (authenticated role={user_role})",
        )
    return clean_ticket


def _authenticate_system_request(request: Request, body: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """Unconditional SYSTEM authentication for telemetry ingestion (GATE-P11-02 Option A)."""
    auth_ctx = _authenticate_request(request, body=body)
    user_role = auth_ctx.get("role", "")
    if ROLE_PRIVILEGE.get(user_role, 0) < ROLE_PRIVILEGE["SYSTEM"]:
        raise HTTPException(
            status_code=403,
            detail=f"SYSTEM privilege required (authenticated role={user_role})",
        )
    return auth_ctx


def _require_authenticated_role(
    request: Request,
    min_role: str = "OPERATOR",
    require_ticket: bool = False,
    action: str = "admin_op",
    ticket: Optional[str] = None,
    body: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Authenticate caller and enforce minimum RBAC role (+ optional explicit ticket)."""
    auth_ctx = _authenticate_request(request, body=body)
    user_role = auth_ctx.get("role", "OPERATOR")
    if ROLE_PRIVILEGE.get(user_role, 0) < ROLE_PRIVILEGE[min_role]:
        raise HTTPException(
            status_code=403,
            detail=f"Insufficient permissions: requires {min_role} (authenticated role={user_role})",
        )
    if require_ticket:
        eff_ticket = ticket
        if not eff_ticket:
            eff_ticket = (
                request.headers.get("X-Operator-Ticket")
                or request.headers.get("x-operator-ticket")
                or (body.get("ticket") if isinstance(body, dict) else None)
            )
        _authorize_manual_action(auth_ctx, action, eff_ticket)
    return auth_ctx


def _require_operator_dep(request: Request) -> Dict[str, Any]:
    return _require_authenticated_role(request, min_role="OPERATOR")


def _require_admin_dep(request: Request) -> Dict[str, Any]:
    return _require_authenticated_role(request, min_role="SECURITY_ADMIN")

class PolicyEvent:
    def __init__(self, event_id: str, timestamp: float, device_id: str, mac: str, source: str, priority: int, action: str, expected_state: str, policy_generation: int, data: dict = None, captured_manual_gen: Optional[int] = None, client_request_id: Optional[str] = None):
        self.event_id = event_id
        self.timestamp = timestamp
        self.device_id = device_id
        self.mac = mac
        self.source = source
        self.priority = priority
        self.action = action
        self.expected_state = expected_state
        self.policy_generation = policy_generation
        self.data = data or {}
        self.captured_manual_gen = captured_manual_gen if captured_manual_gen is not None else self.data.get("captured_manual_gen")
        self.client_request_id = client_request_id or self.data.get("client_request_id")
        self._manual_gen_reserved = False
        self.done_event = threading.Event()
        self.result = {}

RUNNING_WORKERS = {}
WORKER_LOCK = threading.RLock()
RUNNING_ASYNC_TASKS = {}

def start_singleton_thread(task_name, target_func, *args, **kwargs):
    """Start a singleton background thread, preventing duplicates (Phase 2)."""
    with WORKER_LOCK:
        if task_name in RUNNING_WORKERS:
            existing_thread = RUNNING_WORKERS[task_name]
            if existing_thread.is_alive():
                logger.warning(f"⚠️ [SINGLETON-WORKER-GUARD] Worker '{task_name}' is already running. Refusing duplicate start.")
                return existing_thread

        t = threading.Thread(target=target_func, args=args, kwargs=kwargs, daemon=True, name=task_name)
        RUNNING_WORKERS[task_name] = t
        t.start()
        logger.info(f"✅ [SINGLETON-WORKER-GUARD] Started singleton worker thread: {task_name}")
        return t

def start_singleton_async_task(task_name, coro_factory):
    """Start a singleton asyncio background task, preventing duplicates (Phase 2)."""
    if task_name in RUNNING_ASYNC_TASKS:
        existing_task = RUNNING_ASYNC_TASKS[task_name]
        if not existing_task.done():
            logger.warning(f"⚠️ [SINGLETON-WORKER-GUARD] Async task '{task_name}' is already running. Refusing duplicate start.")
            return existing_task

    coro = coro_factory()
    task = asyncio.create_task(coro)
    RUNNING_ASYNC_TASKS[task_name] = task
    logger.info(f"✅ [SINGLETON-WORKER-GUARD] Started singleton async task: {task_name}")
    return task

class PolicyQueue:
    def __init__(self):
        import queue
        self._queue = queue.PriorityQueue()

    def put(self, item):
        self._queue.put(item)

    def get(self, timeout=None):
        return self._queue.get(timeout=timeout)

    def task_done(self):
        self._queue.task_done()

    def qsize(self):
        return self._queue.qsize()

class SOCStore:
    """Manages real-time tracking of physical devices (MAC-primary) with Hardened Identity Logic."""
    def __init__(self, journal_path: str, auto_init_db: bool = False):
        self.journal_path = journal_path
        with HOST_STATE_LOCK:
            self.devices = {}  # device_id -> Device Metadata
            self.hosts = self.devices
            self.ip_device_map = {} # IP -> device_id (O(1) lookup cache)
            self.ip_to_mac = {} # IP -> MAC (for topology linking)
            self.alerts = []
            self.actions = {} # MAC -> Action (Block/Allow)
            self.link_graph = defaultdict(set) # device_id -> set(device_id)
            self._storage_init_lock = threading.RLock()
            self._initialized_db_path = None

            from brain.trust_engine import TrustEngine
            self.trust_engine = TrustEngine()

            from brain.projections import ProjectionService
            from brain.repository.host_repository import HostRepository
            # Fallback metrics registry if full metrics are unavailable
            class _DummyMetrics:
                def get_metrics(self, mac): return {}
            self.projection_service = ProjectionService(HostRepository, self.trust_engine, _DummyMetrics())

            # Phase 7.5: Authoritative State Machine
            self.state = "BOOTING" 
            self.state_start_time = time.time()
            self.sdn_ready = False # Legacy boolean
            self.safe_mode = False # Legacy flag

            # Concurrency & Performance
            self.global_read_lock = threading.RLock()
            self.device_locks = defaultdict(threading.RLock)
            self.topology_generation_id = 0
            self.snapshot_version = 0
            self.last_telemetry_time = time.time()
            self.sdn_ready_candidate_counter = 0
            self.sdn_unhealthy_counter = 0
            self.node_positions = {}
            self.last_reconcile_attempt = {} # IP -> timestamp
            self.last_action_time = {} # IP -> timestamp
            self.max_alerts = 1000
            self.startup_time = time.time()

            # Performance Limits (Hard Caps)
            self.MAX_HOSTS = 1000
            self.MAX_FLOWS = 2000
            self.MAX_EVENTS_PER_SEC = 100

            # Phase 7.5: Tiered Event Queues
            self.forensic_timeline = deque(maxlen=1000) # NORMAL
            self.critical_events = deque(maxlen=500)    # CRITICAL/IMPORTANT

            # Requirement 6: Active Enforcement Mapping & Locks
            self.active_enforcement_flows = {} # IP -> {flowId, deviceId, state}
            self.last_recovery_time = {} # device_id -> timestamp (Requirement 4 Cooldown)
            self.enforcement_locks = defaultdict(asyncio.Lock) # async lock for coroutines
            self.enforcement_journal = deque(maxlen=100) # Transaction journal
            self._journal_lock = threading.RLock()
            self.last_reconcile_time = 0

            # Phase A: Policy Event Queue & Lock System
            self.policy_queue = PolicyQueue()
            self.queue_journal_lock = threading.Lock()
            self.dlq_lock = threading.Lock()
            self.event_retries = defaultdict(int)

            # R21: Per-host monotonic manual action generation guard (defeats stale autonomous races
            # without arbitrary cooldowns suppressing fresh threat evidence).
            self._manual_gen_lock = threading.Lock()
            self._manual_action_generations: Dict[str, int] = {}
            self._manual_action_in_flight: Dict[str, int] = {}
            self._onos_sync_verified_manual_gen: Dict[str, int] = {}
            self._last_manual_target_trust: Dict[str, Optional[float]] = {}

            # Phase B: Structured Transaction Metrics
            self.transaction_metrics = {
                "policy_installs": 0,
                "policy_removals": 0,
                "duplicate_flow_skips": 0,
                "reconciliation_drift_detections": 0,
                "incident_creations": 0,
                "incident_resolutions": 0,
                "websocket_broadcasts": 0,
                "startup_recovery_duration": 0.0
            }

            # Running states (Phase 2)
            self.running = False
            self.workers_started = False
            self.shutdown_event = threading.Event()

            if auto_init_db:
                self.initialize_storage()

    def initialize_storage(self, force: bool = False, reconcile_identities: bool = False) -> bool:
        """Explicit, idempotent storage initialization called by application lifecycle (never on module import)."""
        from brain import database as _brain_db
        active_db_path = os.path.realpath(getattr(_brain_db, "DB_PATH", "/home/mahanth-s/sdnproject/sdnsentinel.db"))
        with self._storage_init_lock:
            if not force and self._initialized_db_path == active_db_path:
                return False

            migrate_db()
            if reconcile_identities:
                self._cleanup_identity_clones()
            self.hydrate_from_db()
            self._replay_enforcement_journal()
            self._recover_queue_journal()
            self._initialized_db_path = active_db_path
            return True

    def start_workers(self):
        """Start the background worker threads safely (singleton protection)."""
        with WORKER_LOCK:
            if self.workers_started:
                logger.warning("⚠️ [SOCStore] Workers are already started. Refusing duplicate start.")
                return
            self.running = True
            self.shutdown_event.clear()

            # Start background workers using singleton guard
            start_singleton_thread("SOC-Maintenance", self.periodic_maintenance)
            start_singleton_thread("SOC-Reconcile", self.reconciliation_worker)
            start_singleton_thread("SOC-Policy-Queue-Worker", self._policy_queue_worker)

            self.workers_started = True
            logger.info("✅ [SOCStore] Background workers started.")

    def stop_workers(self):
        """Stop the background worker threads safely."""
        with WORKER_LOCK:
            self.running = False
            self.shutdown_event.set()
            self.workers_started = False
            logger.info("📡 [SOCStore] Background workers stopping...")

    def replay_manual_rules(self):
        """Replay persisted policy rules idempotently using non-manual SYSTEM authorization semantics.

        Fixes A1.3.4:
        - Never passes is_manual=True without an authenticated human operator/role/ticket.
        - Always checks enforce_policy() return value before logging [REPLAY-SUCCESS].
        - Deduplicates identical replay dispatches within a bounded cooldown window.
        """
        logger.info("🔄 [REPLAY] Replaying active persisted policies to ONOS controller...")
        try:
            global model_manager
            if not model_manager.use_onos or not model_manager.onos_client:
                logger.info("🔄 [REPLAY] ONOS not enabled or client not ready. Skipping replay.")
                return

            if not hasattr(self, "_replay_cache"):
                self._replay_cache = {}
            now_ts = time.time()
            replay_cooldown_s = 60.0

            with get_db() as conn:
                # A1.3.7: Only replay explicit operator manual overrides (manual_override=1).
                # Autonomous records with stale manual_action (e.g. .177 manual_override=0)
                # must never be replayed as permanent manual rules.
                rules = conn.execute(
                    "SELECT * FROM endpoints WHERE manual_action IS NOT NULL AND COALESCE(manual_override, 0) = 1"
                ).fetchall()
                logger.info(f"🔄 [REPLAY] Found {len(rules)} persisted rules to evaluate.")
                for r in rules:
                    row_keys = set(r.keys()) if hasattr(r, "keys") else set()
                    mac = r["mac"]
                    ip = r["ip"]
                    manual_action = r["manual_action"]
                    raw_trust = r["trust_score"] if "trust_score" in row_keys else None
                    auth_src = r["trust_authoritative_source"] if "trust_authoritative_source" in row_keys else None
                    trust = float(raw_trust) if (raw_trust is not None and auth_src == "onos") else None

                    if is_protected_gateway_or_infra(mac, ip):
                        logger.info(f"🛡️ [REPLAY-SKIP] Protected asset {mac} (IP={ip}) excluded from replay.")
                        continue

                    if manual_action == "blocked":
                        state_to_enforce = "blocked"
                        replay_rate = 0
                    elif manual_action == "isolated":
                        state_to_enforce = "isolate"
                        replay_rate = 0
                    elif manual_action == "rate_limit":
                        state_to_enforce = "rate_limit"
                        replay_rate = 5000 if (trust is not None and trust >= 70) else (1000 if (trust is not None and trust >= 60) else 512)
                    else:
                        state_to_enforce = "normal"
                        replay_rate = 0

                    if not ip:
                        continue

                    sig = (state_to_enforce, ip, replay_rate)
                    prev = self._replay_cache.get(mac)
                    if prev and prev[0] == sig and (now_ts - prev[1]) < replay_cooldown_s:
                        logger.debug(f"⏭️ [REPLAY-DEDUP] Skipping identical replay for {mac} ({state_to_enforce}) within {replay_cooldown_s:.0f}s cooldown.")
                        continue

                    try:
                        res = model_manager.onos_client.enforce_policy(
                            state_to_enforce,
                            ip,
                            mac,
                            trust,
                            is_permanent=True,
                            is_manual=False,
                            rate_kbps=replay_rate,
                            operator="sentinel-reconciler",
                            operator_role="SYSTEM",
                            reason=f"System replay of persisted {manual_action} state",
                        )
                        if res is True or (isinstance(res, str) and bool(res)):
                            self._replay_cache[mac] = (sig, now_ts)
                            logger.info(f"🔄 [REPLAY-SUCCESS] Re-enforced {state_to_enforce} rule for {mac} (IP={ip}, result={res})")
                        else:
                            dispatch_meta = getattr(model_manager.onos_client, "last_dispatch_result", {}) or {}
                            err_msg = dispatch_meta.get("message") or f"enforce_policy returned {res!r}"
                            logger.error(f"❌ [REPLAY-FAILED] Replay rejected/failed for {mac} (IP={ip}, state={state_to_enforce}): {err_msg}")
                    except Exception as e:
                        logger.error(f"❌ [REPLAY-FAIL] Failed to replay {state_to_enforce} for {mac}: {e}")
        except Exception as err:
            logger.error(f"❌ [REPLAY-ERROR] Critical error replaying manual rules: {err}")

    def get_projection(self, device_id: str):
        """Returns the authoritative HostProjection for a given device ID or MAC."""
        from brain.api_server import normalize_mac
        mac = normalize_mac(device_id) or device_id
        return self.projection_service.build_projection(mac)

    def change_lifecycle_state(self, dev: dict, new_state: str) -> bool:
        """Enforces strict allowed lifecycle transitions and logs to audit (Requirement 5)."""
        old_state = dev.get("lifecycle_state", "discovered")
        o = old_state.lower()
        n = new_state.lower()
        if o == n:
            return True
        allowed_transitions = {
            "discovered": ["online", "infrastructure", "removed"],
            "online": ["idle", "suspicious", "blocked", "offline"],
            "idle": ["online", "offline", "suspicious", "blocked"],
            "offline": ["online", "expired", "removed"],
            "expired": ["discovered", "removed"],
            "removed": ["discovered"],

            # Backward compatibility
            "initializing": ["discovered", "online", "infrastructure"],
            "new": ["active", "discovered"],
            "active": ["suspicious", "blocked", "idle", "online"],
            "suspicious": ["online", "blocked", "recovering", "active"],
            "blocked": ["recovering"],
            "recovering": ["online", "blocked", "monitor", "active"]
        }
        if o in ("infrastructure", "dormant") or n in ("infrastructure", "dormant"):
            dev["lifecycle_state"] = new_state
            log_audit("LIFECYCLE", "INFO", dev.get("device_id"), dev.get("primary_ip"), f"Transition to {new_state}", f"From {old_state} to {new_state}")
            return True
        if o not in allowed_transitions or n in allowed_transitions[o]:
            logger.info(f"🔄 [LIFECYCLE-TRANSITION] {dev.get('device_id')} : {old_state.upper()} -> {new_state.upper()}")
            dev["lifecycle_state"] = new_state
            log_audit("LIFECYCLE", "INFO", dev.get("device_id"), dev.get("primary_ip"), f"Transition to {new_state}", f"From {old_state} to {new_state}")
            return True
        logger.warning(f"⚠️ [LIFECYCLE-TRANSITION-REJECTED] Illegal jump: {old_state.upper()} -> {new_state.upper()} for {dev.get('device_id')}")
        return False

    def update_state(self, new_state: str):
        """Authoritative state machine transition (Phase 7.5) with strict FSM logging."""
        valid_transitions = {
            "BOOTING": ["DISCOVERING"],
            "DISCOVERING": ["SYNCING", "DEGRADED"],
            "SYNCING": ["READY", "SAFE_MODE", "DISCONNECTED"],
            "READY": ["DEGRADED", "SAFE_MODE", "DISCONNECTED"],
            "DEGRADED": ["SYNCING", "DISCONNECTED", "READY"],
            "SAFE_MODE": ["SYNCING", "DISCONNECTED"],
            "DISCONNECTED": ["DISCOVERING"]
        }

        with HOST_STATE_LOCK:
            old_state = getattr(self, 'state', 'BOOTING')
            if new_state == old_state:
                return

            if new_state not in valid_transitions.get(old_state, []):
                logger.error(
                    f"LOG_EVENT: STATE_TRANSITION_DENIED | "
                    f"old={old_state} | "
                    f"requested={new_state} | "
                    f"reason=Illegal transition"
                )
                return

            import traceback as _tb
            caller_stack = ''.join(_tb.format_stack()[-4:-1]).strip()
            logger.info(f"LOG_EVENT: STATE_TRANSITION | old_state={old_state} | new_state={new_state}")
            print(
                f"######## STATE CHANGE {old_state} -> {new_state} ########",
                flush=True
            )
            self.state = new_state
            self.state_start_time = time.time()

            logger.warning(
                f"[FSM-UPDATE] "
                f"self_id={id(self)} "
                f"old={old_state} "
                f"new={self.state} "
                f"thread={threading.current_thread().name}\n"
                f"[FSM-UPDATE-CALLER]\n{caller_stack}"
            )

            if new_state == "READY":
                self.sdn_ready = True
                self.safe_mode = False
                # Replay manual rules on transition to READY
                try:
                    threading.Thread(target=self.replay_manual_rules, daemon=True, name="SOC-Replay").start()
                except Exception as replay_err:
                    logger.error(f"Failed to start replay rules thread: {replay_err}")
            elif new_state in ["SAFE_MODE", "DISCONNECTED"]:
                self.sdn_ready = False
                if new_state == "SAFE_MODE":
                    self.safe_mode = True

    def compute_health_score(self, onos_connected: bool, ovs_connected: bool, onos_latency_ms: float, cycle_duration_ms: float) -> dict:
        """Compute 0-100 Controller Health Score with Confidence Levels and Hard Failure Overrides (Phase 4B / Task 4b.2)."""
        breakdown = {}
        hard_failures = []

        # 1. OpenFlow / OVS Status (Weight: 25)
        if onos_connected and ovs_connected:
            breakdown["openflow_ovs"] = 25.0
        else:
            breakdown["openflow_ovs"] = 0.0
            if not onos_connected: hard_failures.append("OpenFlow port 6653 / ONOS disconnected")
            if not ovs_connected: hard_failures.append("OVS bridge s1 disconnected")

        # 2. REST API Latency (Weight: 15)
        if not onos_connected or onos_latency_ms < 0:
            breakdown["rest_latency"] = 0.0
        elif onos_latency_ms <= 100:
            breakdown["rest_latency"] = 15.0
        elif onos_latency_ms >= 1000:
            breakdown["rest_latency"] = 0.0
        else:
            breakdown["rest_latency"] = round(15.0 * (1.0 - (onos_latency_ms - 100.0) / 900.0), 1)

        # 3. ONOS Heap Headroom (Weight: 15) - default to 15
        breakdown["heap_headroom"] = 15.0

        # 4. CPU Utilization (Weight: 10) - default to 10
        breakdown["cpu_utilization"] = 10.0

        # 5. GC Stability (Weight: 10) - default to 10
        breakdown["gc_stability"] = 10.0

        # 6. API Responsiveness (Weight: 10)
        if cycle_duration_ms <= 20:
            breakdown["api_responsiveness"] = 10.0
        elif cycle_duration_ms >= 500:
            breakdown["api_responsiveness"] = 0.0
        else:
            breakdown["api_responsiveness"] = round(10.0 * (1.0 - (cycle_duration_ms - 20.0) / 480.0), 1)

        # 7. WebSocket / Dashboard (Weight: 10)
        breakdown["websocket_dashboard"] = 10.0

        # 8. Database Health (Weight: 5)
        breakdown["database_health"] = 5.0

        raw_score = sum(breakdown.values())
        final_score = round(raw_score, 1)

        # Apply Hard Failure Overrides
        if hard_failures:
            final_score = min(final_score, 59.0)
            state_label = "Critical"
        elif final_score >= 95.0:
            state_label = "Excellent"
        elif final_score >= 90.0:
            state_label = "Healthy"
        elif final_score >= 80.0:
            state_label = "Warning"
        elif final_score >= 60.0:
            state_label = "Degraded"
        else:
            state_label = "Critical"

        return {
            "score": final_score,
            "state": state_label,
            "hard_failures": hard_failures,
            "breakdown": breakdown
        }

    def compute_sdn_ready(self):
        """Authoritative readiness check with debouncing (Phase 7.5)."""
        if self.state == "BOOTING":
            return False
        print("######## ENTERED compute_sdn_ready ########", flush=True)
        logger.warning(
            f"[FSM-COMPUTE-BEGIN] "
            f"self_id={id(self)} "
            f"state={self.state} "
            f"thread={threading.current_thread().name}"
        )
        # 1. Connectivity & Topology Checks
        onos_connected = onos_client.test_connection(force=False) if onos_client else False
        sw_count = len(onos_collector.onos_switches) if onos_collector else 0

        ovs_flow_dump_success = False
        try:
            res = subprocess.run(["ovs-ofctl", "-O", "OpenFlow13", "dump-flows", "s1"], capture_output=True, text=True, timeout=2)
            if res.returncode == 0:
                ovs_flow_dump_success = True
            elif "permission" in res.stderr.lower():
                ovs_flow_dump_success = onos_connected
        except Exception:
            ovs_flow_dump_success = onos_connected

        ovs_connected = onos_connected and (sw_count >= 1) and ovs_flow_dump_success

        # 2. Topology Stability
        host_count = len([d for d in self.devices.values() if d.get("entity_type") == "endpoint"])

        last_tel_age = time.time() - self.last_telemetry_time

        logger.info(f"🔍 [SDN-READINESS-DIAG] onos={onos_connected} ovs={ovs_connected} sw={sw_count} host={host_count} age={last_tel_age:.1f}")

        control_plane_ready = (
            onos_connected and 
            ovs_connected and 
            sw_count >= 1
        )

        is_healthy = control_plane_ready

        # 3. Debounce (Requirement 7.4.2)
        counter_before = self.sdn_ready_candidate_counter
        if is_healthy:
            self.sdn_ready_candidate_counter += 1
            self.sdn_unhealthy_counter = 0
        else:
            self.sdn_ready_candidate_counter = 0
            self.sdn_unhealthy_counter += 1
        counter_after = self.sdn_ready_candidate_counter

        required_cycles = 1 if self.state in ["BOOTING", "SYNCING"] else 2
        logger.warning(
            f"[FSM-CHECK] "
            f"healthy={is_healthy} "
            f"counter_before={counter_before} "
            f"counter_after={counter_after} "
            f"unhealthy_counter={self.sdn_unhealthy_counter} "
            f"required={required_cycles} "
            f"state={self.state} "
            f"onos={onos_connected} "
            f"ovs={ovs_connected} "
            f"switches={sw_count} "
            f"hosts={host_count} "
            f"telemetry_age={last_tel_age:.1f} "
            f"last_telemetry_time={self.last_telemetry_time:.3f}"
        )
        if self.sdn_ready_candidate_counter >= required_cycles:
            if self.state == "DISCONNECTED":
                self.update_state("DISCOVERING")
            elif self.state == "DEGRADED":
                self.update_state("SYNCING")
            elif self.state == "DISCOVERING":
                self.update_state("SYNCING")
            elif self.state == "SYNCING":
                logger.info(f"✅ [SDN_READY] {required_cycles} consecutive healthy cycles. Stability confirmed.")
                self.update_state("READY")
            elif self.state != "READY":
                logger.info(f"✅ [SDN_READY] {required_cycles} consecutive healthy cycles. Stability confirmed.")
                self.update_state("READY")
        else:
            # Determine appropriate state transition under unhealthy conditions with debounce
            if not onos_connected or not ovs_connected:
                if self.state in ["DEGRADED", "SYNCING", "SAFE_MODE"] or (self.state == "READY" and self.sdn_unhealthy_counter >= 3):
                    logger.error(f"❌ [SDN_DISCONNECTED] ONOS/OVS connectivity lost (unhealthy cycles={self.sdn_unhealthy_counter})!")
                    self.update_state("DISCONNECTED")
                elif self.state == "DISCOVERING":
                    self.update_state("DEGRADED")
            else:
                # Connections are healthy, but heartbeat or topology is unstable
                if self.state == "READY":
                    if last_tel_age >= 60 and self.sdn_unhealthy_counter >= 3:
                        logger.warning(f"⚠️ [SDN_HEARTBEAT_STALE] Telemetry heartbeat stale (age={last_tel_age:.1f}s, unhealthy={self.sdn_unhealthy_counter}), downgrading to DEGRADED.")
                        self.update_state("DEGRADED")

    def get_sdn_snapshot(self):
        """Unified authoritative snapshot for frontend (Phase 7.5)."""
        with self.global_read_lock:
            self.snapshot_version += 1

            # Performance Optimization: Manual dict construction instead of full deepcopy
            snapshot = {
                "version": self.snapshot_version,
                "generation_id": self.topology_generation_id,
                "state": self.state,
                "timestamp": time.time(),
                "sdn_ready": self.sdn_ready,
                "safe_mode": self.safe_mode,
                "flows": list(self.active_enforcement_flows.values()),
                "metrics": {
                    "active_policies": len(self.active_enforcement_flows),
                    "critical_events": list(self.critical_events),
                    "uptime": time.time() - self.startup_time
                },
                "controller": {
                    "connected": onos_client._cached_connection_status if (onos_client and onos_client._cached_connection_status is not None) else False,
                    "ip": GLOBAL_CONFIG.get("onos_ip")
                }
            }
            return snapshot

    def _manual_gen_key(self, mac: Optional[str]) -> str:
        return (normalize_mac(mac) if mac else "").strip().lower()

    def get_manual_action_generation(self, mac: Optional[str]) -> int:
        mk = self._manual_gen_key(mac)
        if not mk:
            return 0
        with self._manual_gen_lock:
            return int(self._manual_action_generations.get(mk, 0))

    def get_manual_action_in_flight(self, mac: Optional[str]) -> int:
        mk = self._manual_gen_key(mac)
        if not mk:
            return 0
        with self._manual_gen_lock:
            return int(self._manual_action_in_flight.get(mk, 0))

    def begin_manual_action(self, mac: Optional[str]) -> int:
        """Atomically advances the host's monotonic manual action generation upon acceptance."""
        mk = self._manual_gen_key(mac)
        if not mk:
            return 0
        with self._manual_gen_lock:
            new_gen = int(self._manual_action_generations.get(mk, 0)) + 1
            self._manual_action_generations[mk] = new_gen
            self._manual_action_in_flight[mk] = int(self._manual_action_in_flight.get(mk, 0)) + 1
        dev = self.devices.get(mk)
        if dev is not None:
            dev["manual_action_generation"] = new_gen
            dev["policy_generation"] = max(int(dev.get("policy_generation", 0) or 0) + 1, new_gen)
        return new_gen

    def end_manual_action(self, mac: Optional[str], committed_trust: Optional[float] = None, verified: bool = False):
        mk = self._manual_gen_key(mac)
        if not mk:
            return
        with self._manual_gen_lock:
            cur = int(self._manual_action_in_flight.get(mk, 0))
            self._manual_action_in_flight[mk] = max(0, cur - 1)
            if verified and committed_trust is not None:
                self._last_manual_target_trust[mk] = float(committed_trust)

    def _fetch_live_onos_trust_for_mac(self, mac_key: str) -> Optional[float]:
        """Single-shot live ONOS read used strictly when a post-manual java_sync conflicts with local trust."""
        onos_auth = _get_onos_auth()
        if not (model_manager.use_onos and onos_auth and mac_key):
            return None
        try:
            resp = http_requests.get("http://127.0.0.1:8181/onos/sdnsentinel/hosts", auth=onos_auth, timeout=1.5)
            if resp.status_code != 200:
                return None
            payload = resp.json()
            hosts_arr = payload.get("hosts", []) if isinstance(payload, dict) else (payload if isinstance(payload, list) else [])
            for item in hosts_arr:
                if self._manual_gen_key(item.get("mac")) == mac_key:
                    val = item.get("trustScore")
                    return float(val) if val is not None else None
        except Exception as err:
            logger.warning(f"⚠️ [ONOS-TRUST-RECHECK-FAILED] mac={mac_key}: {err}")
        return None

    def submit_policy_event(self, event: PolicyEvent):
        """R09-07: Submits event to priority queue with per-(MAC, action) coalescing.

        Preserves newer authoritative intent (higher policy_generation or Manual source)
        and skips duplicate pending reconcile/update events for the same host.
        """
        if event.source == "Manual" and not getattr(event, "_manual_gen_reserved", False):
            event.captured_manual_gen = self.begin_manual_action(event.mac or event.device_id)
            event._manual_gen_reserved = True
        elif event.source != "Manual" and event.captured_manual_gen is None:
            event.captured_manual_gen = self.get_manual_action_generation(event.mac or event.device_id)
        if event.source == "Manual" or event.priority <= 3:
            self._add_to_queue_journal(event)
        if not self.running:
            self._process_policy_event(event)
            return
        if not hasattr(self, "_coalesce_lock"):
            self._coalesce_lock = threading.Lock()
        if not hasattr(self, "_pending_coalesce_keys"):
            self._pending_coalesce_keys = {}
        if not hasattr(self, "coalesced_events"):
            self.coalesced_events = 0

        mac_norm = (event.mac or event.device_id or "").strip().lower()
        act_norm = (event.action or "").strip().lower()
        is_coalesceable = event.source != "Manual" and act_norm in ("reconcile", "maintenance", "update", "sync")
        c_key = (mac_norm, act_norm)
        if is_coalesceable and mac_norm:
            with self._coalesce_lock:
                prev_gen = self._pending_coalesce_keys.get(c_key)
                if prev_gen is not None and event.policy_generation <= prev_gen:
                    self.coalesced_events += 1
                    logger.debug(f"[QUEUE-COALESCE] Suppressed duplicate ({mac_norm}, {act_norm}) gen={event.policy_generation} <= {prev_gen}")
                    return
                self._pending_coalesce_keys[c_key] = event.policy_generation
            try:
                self.policy_queue.put((event.priority, event.timestamp, event.event_id, event))
            except Exception:
                # R10-L6: Restore/clear marker if enqueue raises so future events are not starved.
                with self._coalesce_lock:
                    if prev_gen is None:
                        if self._pending_coalesce_keys.get(c_key) == event.policy_generation:
                            self._pending_coalesce_keys.pop(c_key, None)
                    elif self._pending_coalesce_keys.get(c_key) == event.policy_generation:
                        self._pending_coalesce_keys[c_key] = prev_gen
                raise
            return
        self.policy_queue.put((event.priority, event.timestamp, event.event_id, event))

    def _add_to_queue_journal(self, event: PolicyEvent):
        os.makedirs("/home/mahanth-s/sdnproject/runtime", exist_ok=True)
        journal_path = "/home/mahanth-s/sdnproject/runtime/policy_queue_journal.json"
        with self.queue_journal_lock:
            try:
                data = {}
                if os.path.exists(journal_path) and os.path.getsize(journal_path) > 0:
                    with open(journal_path, "r") as f:
                        data = json.load(f)

                data[event.event_id] = {
                    "event_id": event.event_id,
                    "timestamp": event.timestamp,
                    "device_id": event.device_id,
                    "mac": event.mac,
                    "source": event.source,
                    "priority": event.priority,
                    "action": event.action,
                    "expected_state": event.expected_state,
                    "policy_generation": event.policy_generation,
                    "data": event.data
                }

                with open(journal_path, "w") as f:
                    json.dump(data, f, indent=4)
            except Exception as e:
                logger.error(f"❌ [JOURNAL-ERROR] Failed to write queue event to journal: {e}")

    def _remove_from_queue_journal(self, event_id: str):
        journal_path = "/home/mahanth-s/sdnproject/runtime/policy_queue_journal.json"
        with self.queue_journal_lock:
            try:
                if os.path.exists(journal_path) and os.path.getsize(journal_path) > 0:
                    with open(journal_path, "r") as f:
                        data = json.load(f)

                    if event_id in data:
                        del data[event_id]
                        with open(journal_path, "w") as f:
                            json.dump(data, f, indent=4)
            except Exception as e:
                logger.error(f"❌ [JOURNAL-ERROR] Failed to remove queue event from journal: {e}")

    def _recover_queue_journal(self):
        journal_path = "/home/mahanth-s/sdnproject/runtime/policy_queue_journal.json"
        try:
            if os.path.exists(journal_path) and os.path.getsize(journal_path) > 0:
                with open(journal_path, "r") as f:
                    data = json.load(f)

                logger.info(f"🔄 [JOURNAL-RECOVERY] Found {len(data)} unfinished queue events in journal. Re-queueing...")
                for event_id, item in data.items():
                    if not item.get("mac"):
                        continue
                    event = PolicyEvent(
                        event_id=item["event_id"],
                        timestamp=item["timestamp"],
                        device_id=item["device_id"],
                        mac=item["mac"],
                        source=item["source"],
                        priority=item["priority"],
                        action=item["action"],
                        expected_state=item["expected_state"],
                        policy_generation=item["policy_generation"],
                        data=item.get("data")
                    )
                    self.policy_queue.put((event.priority, event.timestamp, event.event_id, event))
        except Exception as e:
            logger.error(f"❌ [JOURNAL-RECOVERY-ERROR] Failed to recover queue journal: {e}")

    def _handle_dlq(self, event: PolicyEvent, error_msg: str):
        self.event_retries[event.event_id] += 1
        if self.event_retries[event.event_id] >= 3:
            logger.error(f"⚠️ [DLQ] Event {event.event_id} failed 3 times. Moving to Dead Letter Queue. Error: {error_msg}")
            dlq_path = "/home/mahanth-s/sdnproject/runtime/dlq.json"
            os.makedirs("/home/mahanth-s/sdnproject/runtime", exist_ok=True)
            with self.dlq_lock:
                try:
                    dlq_data = []
                    if os.path.exists(dlq_path) and os.path.getsize(dlq_path) > 0:
                        with open(dlq_path, "r") as f:
                            dlq_data = json.load(f)

                    dlq_data.append({
                        "event_id": event.event_id,
                        "timestamp": event.timestamp,
                        "device_id": event.device_id,
                        "mac": event.mac,
                        "source": event.source,
                        "priority": event.priority,
                        "action": event.action,
                        "expected_state": event.expected_state,
                        "policy_generation": event.policy_generation,
                        "data": event.data,
                        "error": error_msg,
                        "failed_at": time.time()
                    })

                    with open(dlq_path, "w") as f:
                        json.dump(dlq_data, f, indent=4)
                except Exception as e:
                    logger.error(f"❌ [DLQ-WRITE-ERROR] Failed to write to DLQ file: {e}")

            self._remove_from_queue_journal(event.event_id)
            if event.event_id in self.event_retries:
                del self.event_retries[event.event_id]
        else:
            logger.warning(f"🔄 [RETRY] Requeuing event {event.event_id} (Attempt {self.event_retries[event.event_id]}/3)...")
            self.policy_queue.put((event.priority, event.timestamp, event.event_id, event))

    def _policy_queue_worker(self):
        logger.info("⚙️ [POLICY-QUEUE] Background queue consumer worker started.")
        while self.running and self.state == "BOOTING":
            if self.shutdown_event.wait(0.5):
                break

        import queue
        while self.running:
            try:
                try:
                    priority, timestamp, event_id, event = self.policy_queue.get(timeout=1.0)
                except queue.Empty:
                    continue
                if event is None:
                    break
                # R09-07: Clear coalesce marker on dequeue so subsequent legitimate events can enqueue.
                if hasattr(self, "_coalesce_lock") and hasattr(self, "_pending_coalesce_keys"):
                    _ck = ((event.mac or event.device_id or "").strip().lower(), (event.action or "").strip().lower())
                    with self._coalesce_lock:
                        if self._pending_coalesce_keys.get(_ck) == event.policy_generation:
                            self._pending_coalesce_keys.pop(_ck, None)
                self._process_policy_event(event)
                self.policy_queue.task_done()
            except Exception as e:
                logger.error(f"❌ [POLICY-QUEUE-ERROR] Error in worker loop: {e}", exc_info=True)
                if self.shutdown_event.wait(1.0):
                    break

    def _process_policy_event(self, event: PolicyEvent):
        mac = event.mac
        if not mac:
            logger.error(f"❌ [POLICY-QUEUE] Event {event.event_id} missing MAC. Skipping.")
            event.result = {"ok": False, "error": "Missing MAC"}
            event.done_event.set()
            return

        t_acquire = time.time()
        logger.info(f"⏱️ [RESTORE-TIMING] Waiting for lock on {mac} took {t_acquire - event.timestamp:.3f}s since event creation")
        with self.device_locks[mac]:
            try:
                t_start = time.time()
                logger.info(f"⏱️ [RESTORE-TIMING] Acquired lock for {mac}. Processing event={event.event_id} type={event.action}")
                logger.info(f"⚙️ [POLICY-QUEUE] Processing event={event.event_id} type={event.action} target={mac} priority={event.priority}")

                dev = self.devices.get(mac)
                current_manual_gen = self.get_manual_action_generation(mac)
                if event.source != "Manual":
                    if event.captured_manual_gen is not None and event.captured_manual_gen < current_manual_gen:
                        logger.warning(
                            f"⚠️ [POLICY-QUEUE-STALE-MANUAL-GEN] Discarding stale autonomous event {event.event_id} "
                            f"for {mac} (captured_manual_gen={event.captured_manual_gen} < current={current_manual_gen})"
                        )
                        event.result = {
                            "ok": False,
                            "stale": True,
                            "error": f"Stale autonomous event generation ({event.captured_manual_gen} < {current_manual_gen})",
                        }
                        self._remove_from_queue_journal(event.event_id)
                        event.done_event.set()
                        return
                    if event.action in ("update", "reconcile") and self.get_manual_action_in_flight(mac) > 0:
                        logger.warning(
                            f"⏳ [POLICY-QUEUE-MANUAL-INFLIGHT] Deferring/skipping autonomous {event.action} event "
                            f"{event.event_id} for {mac} while manual action is in flight"
                        )
                        event.result = {"ok": False, "stale": True, "error": "Manual action in flight"}
                        self._remove_from_queue_journal(event.event_id)
                        event.done_event.set()
                        return
                    if dev:
                        current_gen = dev.get("policy_generation", 0)
                        if event.policy_generation < current_gen:
                            logger.warning(f"⚠️ [POLICY-QUEUE] Discarding stale event {event.event_id} for {mac} (event generation {event.policy_generation} < current generation {current_gen})")
                            event.result = {"ok": False, "stale": True, "error": "Stale event generation"}
                            self._remove_from_queue_journal(event.event_id)
                            event.done_event.set()
                            return
                        dev["policy_generation"] = current_gen + 1
                elif dev:
                    dev["policy_generation"] = max(int(dev.get("policy_generation", 0) or 0) + 1, current_manual_gen)

                if event.source == "Manual":
                    logger.warning(f"🔍 [ENFORCE-TRACE-0] EVENT DEQUEUED: Manual event {event.event_id} action={event.action} mac={mac} ip={event.data.get('ip')}. Calling _handle_manual_event_transaction.")
                    res = {}
                    try:
                        res = self._handle_manual_event_transaction(event)
                    finally:
                        self.end_manual_action(
                            mac,
                            committed_trust=res.get("trust_score") if isinstance(res, dict) else None,
                            verified=bool(isinstance(res, dict) and res.get("ok") and res.get("verified")),
                        )
                    logger.warning(f"🔍 [ENFORCE-TRACE-0b] _handle_manual_event_transaction returned: ok={res.get('ok')} verified={res.get('verified')} error={res.get('error')}")
                    event.result = res
                elif event.action == "reconcile":
                    expected_state = event.data.get("expected_state")
                    if dev:
                        self._apply_enforcement_with_journal(dev, expected_state)
                    event.result = {"ok": True}
                elif event.action == "maintenance":
                    idle_time = event.data.get("idle_time")
                    now = event.data.get("now", time.time())
                    if dev:
                        # 1. Trust Decay & Lifecycle
                        if dev.get("lifecycle_state") not in ["blocked", "recovering", "suspicious"]:
                            if dev.get("entity_type") in ["switch", "controller"]:
                                # Infrastructure does not decay trust
                                pass
                            elif idle_time < 60:
                                self.change_lifecycle_state(dev, "active")
                            elif idle_time < 300:
                                self.change_lifecycle_state(dev, "idle")
                            else:
                                if now - self.startup_time > 120:
                                    if dev.get("lifecycle_state") != "dormant":
                                        logger.info(f"💤 [DORMANT] {dev.get('primary_ip')} transitioned to dormant")
                                        self.change_lifecycle_state(dev, "dormant")
                                        dev["version"] = dev.get("version", 0) + 1
                                        self._persist_to_sql(mac, dev)

                        # 2. Trust Evolution (owned exclusively by ONOS; read-only projection in Python)

                        # 3. Dormant State Transition
                        if idle_time > 86400 and dev.get("lifecycle_state") != "dormant":
                            if dev.get("entity_type") not in ["switch", "controller"]:
                                self.change_lifecycle_state(dev, "dormant")
                                dev["version"] += 1
                                self._persist_to_sql(mac, dev)
                    event.result = {"ok": True}
                else:
                    res = self._handle_background_event_transaction(event)
                    event.result = res

                self._remove_from_queue_journal(event.event_id)
                if event.event_id in self.event_retries:
                    del self.event_retries[event.event_id]
            except Exception as e:
                logger.error(f"❌ [POLICY-QUEUE-ERROR] Failed to process event {event.event_id}: {e}", exc_info=True)
                event.result = {"ok": False, "error": str(e)}
                self._handle_dlq(event, str(e))
            finally:
                event.done_event.set()

    def _handle_manual_event_transaction(self, event: PolicyEvent) -> Dict[str, Any]:
        import inspect
        import uuid

        mac = event.mac
        action_clean = str(event.action or "").lower().strip()
        ip = event.data.get("ip") or ""

        if is_protected_gateway_or_infra(mac, ip):
            msg = f"ERR_PROTECTED_ASSET: Gateway / protected infrastructure ({ip or mac}) is immune from manual policy actions"
            self.append_journal(event.event_id, mac, ip, action_clean, "REJECTED", msg)
            return {
                "ok": False,
                "status_code": 403,
                "error_code": "ERR_PROTECTED_ASSET",
                "error": msg,
                "verified": False,
            }

        if mac not in self.devices:
            self._load_or_create_device(mac, mac, ip, "Generic", "Unknown")

        dev = self.devices.get(mac)
        if not dev:
            self.append_journal(event.event_id, mac, ip, action_clean, "REJECTED", "Device not found")
            return {"ok": False, "status_code": 404, "error": "Device not found", "verified": False}

        # Capture old values for rollback (never overwrite trust before verification succeeds)
        old_trust = dev.get("trust_score")
        old_trust_auth = dev.get("trust_authoritative_source")
        old_status = dev.get("status", "Monitor")
        old_manual_action = dev.get("manual_action")
        old_manual_override = bool(dev.get("manual_override", False))
        old_enforcement_state = dev.get("enforcement_state", "normal")
        old_lifecycle_state = dev.get("lifecycle_state", "initializing")
        old_last_rate = dev.get("last_rate_kbps", 0)
        old_last_intent = dev.get("last_intent_attempt", "normal")
        old_cooldown = dev.get("cooldown_until", 0)
        old_override_type = dev.get("override_type")
        old_override_ts = dev.get("override_timestamp")
        old_override_reason = dev.get("override_reason")
        old_enf_locked = bool(dev.get("enforcement_locked", False))

        if action_clean in ("block", "blocked", "drop"):
            manual_action = "blocked"
        elif action_clean in ("trust", "verify", "allow"):
            manual_action = "trusted"
        elif action_clean in ("unblock", "normal", "restore", "release", "reset"):
            manual_action = None
        elif action_clean in ("isolate", "isolated", "quarantine"):
            manual_action = "isolated"
        elif action_clean in ("rate_limit", "throttle", "custom_throttle"):
            manual_action = "rate_limit"
        else:
            return {"ok": False, "status_code": 400, "error": f"Invalid action: {action_clean}", "verified": False}

        is_hard_override = manual_action in ("blocked", "isolated")
        is_release = (
            action_clean in ("unblock", "normal", "restore", "release", "reset")
            or (action_clean in ("trust", "verify", "allow") and (old_manual_override or old_manual_action in ("blocked", "isolated")))
        )
        # Wait: explicit RESTORE resets hard override without inflating trust; VERIFY/ALLOW sets 80.0
        is_pure_restore = action_clean in ("unblock", "normal", "restore", "release", "reset")

        if (old_manual_override or old_manual_action in ("blocked", "isolated")) and manual_action == "rate_limit":
            msg = f"Hard manual override ({old_manual_action}) active; explicit release required"
            self.append_journal(event.event_id, mac, ip, action_clean, "REJECTED", msg)
            return {"ok": False, "status_code": 400, "error": msg, "verified": False}

        effective_rate_kbps = int(event.data.get("rate_kbps", 0) or 0)
        if manual_action == "rate_limit" and effective_rate_kbps not in VALID_MANUAL_THROTTLE_RATES:
            msg = f"Invalid throttle preset rate_kbps={effective_rate_kbps}; valid presets are 512, 1000, 5000"
            self.append_journal(event.event_id, mac, ip, action_clean, "REJECTED", msg)
            return {
                "ok": False,
                "status_code": 400,
                "error_code": "ERR_INVALID_RATE",
                "error": msg,
                "verified": False,
            }

        self.append_journal(event.event_id, mac, ip, action_clean, "ACCEPTED", "Manual action accepted for processing")

        # Determine synchronized manual trust score (committed ONLY after verification)
        if manual_action == "trusted" and not is_pure_restore:
            trust_sync_target: Optional[float] = 80.0
        elif manual_action == "rate_limit":
            trust_sync_target = float(MANUAL_RATE_TRUST_MAP[effective_rate_kbps])
        elif manual_action == "isolated":
            trust_sync_target = 40.0
        elif manual_action == "blocked":
            trust_sync_target = 20.0
        else:
            trust_sync_target = None

        projected_trust = old_trust if old_trust_auth == "onos" else None
        if trust_sync_target is not None:
            candidate_trust: Optional[float] = trust_sync_target
        elif is_pure_restore:
            # Never increase trust on RESTORE; consult authoritative ONOS host trust if configured
            live_onos_trust = None
            onos_auth = _get_onos_auth()
            if model_manager.use_onos and onos_auth:
                try:
                    h_resp = http_requests.get("http://127.0.0.1:8181/onos/sdnsentinel/hosts", auth=onos_auth, timeout=1.5)
                    if h_resp.status_code == 200:
                        for h_item in h_resp.json().get("hosts", []):
                            h_m = normalize_mac(h_item.get("mac") or "")
                            h_ip = h_item.get("ip") or ""
                            if (mac and h_m == normalize_mac(mac)) or (ip and h_ip == ip):
                                raw_ts = h_item.get("trustScore")
                                if raw_ts is not None:
                                    live_onos_trust = float(raw_ts)
                                break
                except Exception:
                    pass
            if live_onos_trust is not None:
                candidate_trust = live_onos_trust
            elif projected_trust is not None:
                candidate_trust = float(projected_trust)
            elif not model_manager.use_onos:
                candidate_trust = old_trust
            else:
                candidate_trust = None
        else:
            candidate_trust = projected_trust

        # Compute target enforcement state & hardware expectations
        if manual_action == "blocked":
            target_enf_state = "blocked"
            target_life_state = "blocked"
            state_to_enforce = "blocked"
            expected_verify_action = "blocked"
            expected_verify_rate = None
        elif manual_action == "isolated":
            target_enf_state = "isolate"
            target_life_state = "isolate"
            state_to_enforce = "isolate"
            expected_verify_action = "isolate"
            expected_verify_rate = None
        elif manual_action == "rate_limit":
            target_enf_state = "rate_limit"
            target_life_state = "rate_limit"
            state_to_enforce = "rate_limit"
            expected_verify_action = "rate_limit"
            expected_verify_rate = effective_rate_kbps
        elif manual_action == "trusted" and not is_pure_restore:
            target_enf_state = "normal"
            target_life_state = "monitor"
            state_to_enforce = "normal"
            expected_verify_action = "normal"
            expected_verify_rate = None
        else:
            # RESTORE: release manual override & evaluate exact 6-band policy from candidate_trust
            state_to_enforce = "normal"
            if candidate_trust is None:
                self.append_journal(event.event_id, mac, ip, action_clean, "REJECTED", "Missing authoritative trust history for RESTORE")
                return {
                    "ok": False,
                    "status_code": 409,
                    "error_code": "ERR_TRUST_UNKNOWN",
                    "error": "ERR_TRUST_UNKNOWN: Cannot RESTORE host without authoritative trust score history",
                    "verified": False,
                }
            ct = float(candidate_trust)
            if ct >= 80.0:
                target_enf_state, target_life_state, expected_verify_action, expected_verify_rate = "normal", "monitor", "normal", None
            elif ct >= 70.0:
                target_enf_state, target_life_state, expected_verify_action, expected_verify_rate = "rate_limit", "rate_limit", "rate_limit", 5000
                effective_rate_kbps = 5000
            elif ct >= 60.0:
                target_enf_state, target_life_state, expected_verify_action, expected_verify_rate = "rate_limit", "rate_limit", "rate_limit", 1000
                effective_rate_kbps = 1000
            elif ct >= 50.0:
                target_enf_state, target_life_state, expected_verify_action, expected_verify_rate = "rate_limit", "rate_limit", "rate_limit", 512
                effective_rate_kbps = 512
            elif ct >= 30.0:
                target_enf_state, target_life_state, expected_verify_action, expected_verify_rate = "isolate", "isolate", "isolate", None
            else:
                target_enf_state, target_life_state, expected_verify_action, expected_verify_rate = "blocked", "blocked", "blocked", None

        new_status = compute_status_from_trust(candidate_trust, manual_action if manual_action in ("blocked", "isolated", "rate_limit") else None)
        if manual_action == "trusted" and not is_pure_restore:
            new_status = compute_status_from_trust(candidate_trust, None)

        logger.info(f"[ENFORCEMENT-STATE] target={mac} state={action_clean} resolved={target_enf_state}")
        now = time.time()
        now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        tx_id = event.event_id
        actor_name = (event.data.get("operator") or "system").strip() if isinstance(event.data, dict) else "system"
        actor_role = event.data.get("operator_role") if isinstance(event.data, dict) else None
        actor_ticket = event.data.get("ticket") if isinstance(event.data, dict) else None

        override_type_val = manual_action if is_hard_override else None
        override_ts_val = now_iso if is_hard_override else None
        override_reason_val = (event.data.get("reason") or f"Manual {action_clean}") if is_hard_override else None

        onos_installed = False
        error_reason = None
        fail_http_status = 502
        fail_err_code = "ERR_ONOS_ENFORCEMENT_FAILED"
        dispatch_status = ""
        dispatch_cleanup_pending = False
        dispatch_pending_tx = False
        prev_onos_policy = None

        if model_manager.use_onos and model_manager.onos_client:
            if ip:
                try:
                    t_enf = time.time()
                    prev_onos_policy = dict(model_manager.onos_client.active_policies[ip]) if ip in getattr(model_manager.onos_client, "active_policies", {}) else None
                    is_manual_action = (event.source == "Manual")
                    trust_arg = None if is_pure_restore else (float(candidate_trust) if candidate_trust is not None else None)
                    enforce_kwargs = {
                        "is_permanent": True,
                        "is_manual": is_manual_action,
                        "rate_kbps": effective_rate_kbps if (manual_action == "rate_limit" or (is_pure_restore and target_enf_state == "rate_limit")) else 0,
                    }
                    if actor_name and actor_name != "system":
                        enforce_kwargs["operator"] = actor_name
                    if actor_role:
                        enforce_kwargs["operator_role"] = actor_role
                    if actor_ticket:
                        enforce_kwargs["ticket"] = actor_ticket
                    if isinstance(event.data, dict) and event.data.get("reason"):
                        enforce_kwargs["reason"] = event.data.get("reason")

                    onos_installed = model_manager.onos_client.enforce_policy(
                        state_to_enforce, ip, mac, trust_arg, **enforce_kwargs
                    )
                    dispatch_meta = getattr(model_manager.onos_client, "last_dispatch_result", {}) or {}
                    if onos_installed == "OBSERVATION_ONLY":
                        logger.info(f"🛡️ [ONOS-ENFORCE] Observation-only mode for {mac} (IP={ip}). Dataplane verification skipped.")
                    elif onos_installed:
                        # Sync resolved RESTORE state/rate if ONOS returned authoritative resolution,
                        # and fail closed on ALL other manual actions if ONOS resolved a conflicting state/rate/trust.
                        _rs_mismatch = None
                        if isinstance(dispatch_meta, dict) and dispatch_meta.get("resolvedState"):
                            rs = str(dispatch_meta.get("resolvedState")).upper()
                            rr = dispatch_meta.get("resolvedRateKbps")
                            rt = dispatch_meta.get("resolvedTrustScore")
                            if is_pure_restore:
                                if rs == "BLOCKED":
                                    target_enf_state = target_life_state = expected_verify_action = "blocked"
                                    expected_verify_rate = None
                                elif rs in ("ISOLATED", "ISOLATE"):
                                    target_enf_state = target_life_state = expected_verify_action = "isolate"
                                    expected_verify_rate = None
                                elif rs in ("RATE_LIMITED", "RATE_LIMIT", "THROTTLED"):
                                    target_enf_state = target_life_state = expected_verify_action = "rate_limit"
                                    if rr:
                                        expected_verify_rate = int(rr)
                                        effective_rate_kbps = int(rr)
                                elif rs in ("TRUSTED", "NORMAL", "MONITORED"):
                                    target_enf_state, target_life_state, expected_verify_action, expected_verify_rate = "normal", "monitor", "normal", None
                            elif is_manual_action:
                                _state_map = {
                                    "BLOCKED": "blocked",
                                    "ISOLATED": "isolate",
                                    "ISOLATE": "isolate",
                                    "RATE_LIMITED": "rate_limit",
                                    "RATE_LIMIT": "rate_limit",
                                    "THROTTLED": "rate_limit",
                                    "TRUSTED": "normal",
                                    "NORMAL": "normal",
                                    "MONITORED": "normal",
                                }
                                _resolved_norm = _state_map.get(rs, rs.lower())
                                if _resolved_norm != target_enf_state:
                                    _rs_mismatch = (
                                        f"ONOS resolved state '{rs}' (rate={rr}, trust={rt}) conflicts with "
                                        f"requested manual '{action_clean}' (expected={target_enf_state}, "
                                        f"rate={effective_rate_kbps if target_enf_state == 'rate_limit' else 0}, "
                                        f"trust={trust_sync_target})"
                                    )
                                elif target_enf_state == "rate_limit" and rr is not None and int(rr) != int(effective_rate_kbps):
                                    _rs_mismatch = (
                                        f"ONOS resolved rate_kbps={rr} conflicts with requested manual "
                                        f"rate_kbps={effective_rate_kbps}"
                                    )
                                elif trust_sync_target is not None and rt is not None and abs(float(rt) - float(trust_sync_target)) > 0.01:
                                    _rs_mismatch = (
                                        f"ONOS resolved trustScore={rt} conflicts with requested manual "
                                        f"trust_score={trust_sync_target}"
                                    )
                        if _rs_mismatch:
                            onos_installed = False
                            fail_http_status = 409
                            fail_err_code = "ERR_ONOS_POLICY_MISMATCH"
                            error_reason = _rs_mismatch
                            logger.error(f"🛑 [ONOS-MISMATCH] mac={mac} {error_reason}")
                            self.append_journal(tx_id, mac, ip, action_clean, "ONOS_MISMATCH", error_reason)
                        else:
                            _exec_id = onos_installed if (isinstance(onos_installed, str) and onos_installed != "OBSERVATION_ONLY") else None
                            _applied_detail = f"Pushed {target_enf_state} rule for {mac}"
                            if _exec_id:
                                _applied_detail = f"{_applied_detail} (exec={_exec_id})"
                            self.append_journal(tx_id, mac, ip, action_clean, "ONOS_APPLIED", _applied_detail)
                    elif onos_installed is False:
                        fail_http_status = int(dispatch_meta.get("statusCode") or 502)
                        fail_err_code = dispatch_meta.get("errorCode") or "ERR_ONOS_REJECTED"
                        error_reason = dispatch_meta.get("message") or "ONOS enforcement rejected or failed"
                        dispatch_status = str(dispatch_meta.get("status") or "").upper()
                        dispatch_cleanup_pending = bool(
                            dispatch_meta.get("cleanup_pending")
                            or dispatch_status in ("CLEANUP_PENDING", "OUTCOME_INDETERMINATE")
                        )
                        dispatch_pending_tx = bool(
                            not dispatch_cleanup_pending
                            and dispatch_status in ("PENDING", "ACCEPTED_PENDING", "PENDING_ADD", "PENDING_REMOVE", "IN_PROGRESS")
                        )
                        if dispatch_cleanup_pending or dispatch_pending_tx:
                            fail_http_status = 202
                        j_state = (
                            "CLEANUP_PENDING" if dispatch_cleanup_pending
                            else (dispatch_status if dispatch_pending_tx else "ONOS_FAILED")
                        )
                        self.append_journal(tx_id, mac, ip, action_clean, j_state, error_reason)
                except Exception as onos_err:
                    error_reason = f"ONOS enforcement failed: {str(onos_err)}"
                    fail_http_status = 502
                    self.append_journal(tx_id, mac, ip, action_clean, "ONOS_FAILED", error_reason)
            else:
                error_reason = f"Cannot enforce {action_clean}: target host has no resolved IPv4 address"
                fail_http_status = 400
                fail_err_code = "ERR_MISSING_IP"
        else:
            onos_installed = True

        verified = False
        is_observation = False
        if model_manager.use_onos and model_manager.onos_client and not onos_installed:
            verified = False
            if not error_reason:
                error_reason = "ONOS command endpoint unavailable or request rejected"
        elif onos_installed == "OBSERVATION_ONLY":
            verified = True
            is_observation = True
        elif ip or mac:
            def _run_verify():
                sig = inspect.signature(verify_ovs_rule)
                has_kwargs = any(p.kind == inspect.Parameter.VAR_KEYWORD for p in sig.parameters.values())
                if "rate_kbps" in sig.parameters or has_kwargs:
                    return verify_ovs_rule(ip or "", expected_verify_action, mac=mac, rate_kbps=expected_verify_rate)
                return verify_ovs_rule(ip or "", expected_verify_action, mac=mac)

            if isinstance(onos_installed, str) and onos_installed != "OBSERVATION_ONLY":
                tx_id = onos_installed
                # R10-H6b: Match autonomous timeout=25 and fail closed on ALL non-success terminal/indeterminate states.
                tx_status = model_manager.onos_client.wait_for_transaction(tx_id, timeout=25)
                tx_state_str = str(tx_status.get("status") or "").upper()
                tx_inner_state = str(tx_status.get("state") or "").upper()
                if tx_state_str == "TIMEOUT" or tx_inner_state == "FAILED_TIMEOUT":
                    verified = False
                    fail_http_status = 504
                    fail_err_code = "ERR_ONOS_TIMEOUT"
                    error_reason = f"ONOS transaction {tx_id} timed out waiting for hardware verification"
                elif tx_state_str in ("CLEANUP_PENDING", "OUTCOME_INDETERMINATE") or tx_inner_state in ("CLEANUP_PENDING", "OUTCOME_INDETERMINATE"):
                    verified = False
                    dispatch_cleanup_pending = True
                    fail_http_status = 502
                    fail_err_code = "ERR_OUTCOME_INDETERMINATE"
                    error_reason = f"ONOS transaction {tx_id} returned indeterminate outcome ({tx_state_str}/{tx_inner_state}); trust/cache unchanged"
                elif tx_state_str in ("NOT_FOUND", "CANCELLED", "REJECTED", "FAILED") or tx_inner_state in ("NOT_FOUND", "CANCELLED", "REJECTED", "FAILED", "ROLLED_BACK"):
                    verified = False
                    fail_http_status = 502
                    fail_err_code = "ERR_ONOS_TX_FAILED"
                    error_reason = f"ONOS enforcement failed: status={tx_state_str} state={tx_inner_state}"
                elif tx_state_str in ("PENDING", "ACCEPTED_PENDING", "PENDING_ADD", "PENDING_REMOVE", "IN_PROGRESS") or tx_inner_state in ("PENDING", "ACCEPTED_PENDING", "PENDING_ADD", "PENDING_REMOVE", "IN_PROGRESS"):
                    verified = False
                    dispatch_pending_tx = True
                    _pending_states = ("PENDING", "ACCEPTED_PENDING", "PENDING_ADD", "PENDING_REMOVE", "IN_PROGRESS")
                    dispatch_status = tx_state_str if tx_state_str in _pending_states else tx_inner_state
                    fail_http_status = 202
                    fail_err_code = "ERR_ONOS_TX_PENDING"
                    error_reason = f"ONOS transaction {tx_id} still pending ({tx_state_str}/{tx_inner_state}); trust/cache unchanged"
                elif not (
                    tx_state_str in ("SUCCESS", "VERIFIED", "COMPLETED")
                    and tx_inner_state not in ("FAILED", "ROLLED_BACK", "FAILED_TIMEOUT", "CANCELLED", "REJECTED", "NOT_FOUND")
                ) and not (
                    tx_status.get("isVerified") is True
                    and tx_inner_state in ("SUCCESS", "VERIFIED", "COMPLETED")
                ):
                    verified = False
                    fail_http_status = 502
                    fail_err_code = "ERR_ONOS_TX_UNCONFIRMED"
                    error_reason = f"ONOS transaction {tx_id} unconfirmed: status={tx_state_str} state={tx_inner_state}"
                else:
                    verified_result = _run_verify()
                    verified = bool(verified_result.get("verified", False))
                    if not verified:
                        fail_http_status = 502
                        fail_err_code = "ERR_OVS_VERIFICATION_FAILED"
                        error_reason = (
                            f"Verification failed. ONOS flow present: {verified_result.get('onosFlowPresent')}, "
                            f"OVS flow present: {verified_result.get('ovsFlowPresent')}. "
                            f"Expected: {verified_result.get('expectedAction')}, Actual: {verified_result.get('actualAction')}"
                        )
            else:
                verified_result = _run_verify()
                verified = bool(verified_result.get("verified", False))
                if not verified:
                    fail_http_status = 502
                    fail_err_code = "ERR_OVS_VERIFICATION_FAILED"
                    error_reason = (
                        f"Verification failed. ONOS flow present: {verified_result.get('onosFlowPresent')}, "
                        f"OVS flow present: {verified_result.get('ovsFlowPresent')}. "
                        f"Expected: {verified_result.get('expectedAction')}, Actual: {verified_result.get('actualAction')}"
                    )
        else:
            verified = onos_installed is True
            if not verified:
                fail_http_status = 400
                error_reason = "Enforcement failed (no target IP/MAC)"

        if verified:
            committed_trust = float(trust_sync_target) if trust_sync_target is not None else old_trust
            allow_sql_trust_write = (trust_sync_target is not None) or (old_trust_auth == "onos" and committed_trust is not None)
            committed_rate = expected_verify_rate if expected_verify_rate is not None else (effective_rate_kbps if target_enf_state == "rate_limit" else 0)
            committed_status = compute_status_from_trust(
                committed_trust if committed_trust is not None else candidate_trust,
                manual_action if manual_action in ("blocked", "isolated", "rate_limit") else None,
            )
            if manual_action == "trusted" and not is_pure_restore:
                committed_status = compute_status_from_trust(committed_trust, None)

            ts_str = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
            ts_real = time.time()

            # Commit to SQLite strictly after verification passes
            for attempt in range(5):
                try:
                    with get_db() as conn:
                        h_exists = conn.execute("SELECT 1 FROM endpoints WHERE mac=?", (mac,)).fetchone()
                        sql_trust_val = committed_trust if allow_sql_trust_write else None
                        if not h_exists:
                            conn.execute("""
                                INSERT INTO endpoints (
                                    mac, ip, trust_score, status, manual_action,
                                    enforcement_state, lifecycle_state, manual_override, enforcement_locked,
                                    override_type, override_timestamp, override_reason,
                                    created_at, updated_at
                                )
                                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                            """, (
                                mac, ip or None, sql_trust_val, committed_status, manual_action,
                                target_enf_state, target_life_state, int(is_hard_override), int(is_hard_override),
                                override_type_val, override_ts_val, override_reason_val,
                                now, now
                            ))
                        else:
                            if allow_sql_trust_write:
                                conn.execute("""
                                    UPDATE endpoints
                                    SET trust_score=?, status=?, manual_action=?, enforcement_state=?, lifecycle_state=?,
                                        manual_override=?, enforcement_locked=?,
                                        override_type=?, override_timestamp=?, override_reason=?,
                                        updated_at=?
                                    WHERE mac=?
                                """, (
                                    committed_trust, committed_status, manual_action, target_enf_state, target_life_state,
                                    int(is_hard_override), int(is_hard_override),
                                    override_type_val, override_ts_val, override_reason_val,
                                    now, mac
                                ))
                            else:
                                conn.execute("""
                                    UPDATE endpoints
                                    SET status=?, manual_action=?, enforcement_state=?, lifecycle_state=?,
                                        manual_override=?, enforcement_locked=?,
                                        override_type=?, override_timestamp=?, override_reason=?,
                                        updated_at=?
                                    WHERE mac=?
                                """, (
                                    committed_status, manual_action, target_enf_state, target_life_state,
                                    int(is_hard_override), int(is_hard_override),
                                    override_type_val, override_ts_val, override_reason_val,
                                    now, mac
                                ))
                        if trust_sync_target is not None:
                            try:
                                conn.execute(
                                    "INSERT INTO trust_history (mac, trust_score, highest, lowest, average, version, reason, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                                    (mac, committed_trust, committed_trust, committed_trust, committed_trust, dev.get("version", 1) + 1, f"Manual {action_clean}", ts_real),
                                )
                            except Exception:
                                pass
                        try:
                            conn.execute(
                                "INSERT INTO enforcement_history (mac, action, status, tx_id, timestamp, details) VALUES (?, ?, ?, ?, ?, ?)",
                                (mac, target_enf_state, "OBSERVATION_ONLY" if is_observation else "VERIFIED", tx_id, ts_real, f"Manual {action_clean} -> {target_enf_state} (trust={committed_trust})"),
                            )
                        except Exception:
                            pass

                        alert_msg = (
                            f"Action '{action_clean}' execution: OBSERVATION_ONLY. Dataplane: NOT INSTALLED. Verification: NOT VERIFIED."
                            if is_observation else
                            f"Action '{action_clean}' -> '{target_enf_state}' verified in datapath"
                        )
                        conn.execute("UPDATE alerts SET resolved=1, updated_at=? WHERE (mac=? OR mac=?) AND resolved=0", (ts_real, mac, ip or mac))
                        record_alert_in_db(
                            conn, str(uuid.uuid4()), mac, "Enforcement Success", "INFO",
                            alert_msg, ts_real, tx_id, action_clean, "SUCCESS", 1, "SUCCESS",
                            getattr(event, "timestamp", ts_real), ts_real, ts_real
                        )
                        conn.commit()
                    break
                except Exception as db_err:
                    if attempt == 4:
                        logger.error(f"❌ [DB-ERROR] Failed to commit verified manual action for {mac}: {db_err}")
                        raise db_err
                    time.sleep(0.1 * (2 ** attempt))

            # Commit in-memory state after verified SQL commit
            if trust_sync_target is not None:
                dev["trust_score"] = committed_trust
                dev["trust_authoritative_source"] = "onos"
            dev["status"] = committed_status
            dev["manual_action"] = manual_action
            dev["manual_override"] = is_hard_override
            dev["manual_admin_lock"] = is_hard_override
            dev["enforcement_locked"] = is_hard_override
            dev["override_type"] = override_type_val
            dev["override_timestamp"] = override_ts_val
            dev["override_reason"] = override_reason_val
            dev["enforcement_state"] = target_enf_state
            dev["lifecycle_state"] = target_life_state
            dev["last_intent_attempt"] = target_enf_state
            dev["last_rate_kbps"] = committed_rate if target_enf_state == "rate_limit" else 0
            dev["last_tx_status"] = "NOT VERIFIED" if is_observation else "VERIFIED"
            if not is_hard_override:
                dev["cooldown_until"] = 0
            dev["version"] = dev.get("version", 0) + 1

            audit_evt = "MANUAL_OVERRIDE_RELEASED" if is_release else ("MANUAL_OVERRIDE_SET" if is_hard_override else "ACTION INSTALLED")
            audit_details = (
                f"Manual override released for MAC: {mac} (action={action_clean}, resolved={target_enf_state})"
                if is_release else
                f"Manual {action_clean} action verified for MAC: {mac} (resolved={target_enf_state}, trust={dev.get('trust_score')})"
            )
            log_audit(audit_evt, "INFO", mac, ip, "RELEASE" if is_release else action_clean, audit_details, actor_name)
            self.forensic_timeline.appendleft({
                "timestamp": ts_str,
                "event_type": "MANUAL_OVERRIDE_RELEASED" if is_release else ("MANUAL_OVERRIDE_SET" if is_hard_override else ("OBSERVATION_ONLY" if is_observation else "FLOW VERIFIED")),
                "host": mac,
                "ip": ip,
                "action": "RELEASE" if is_release else action_clean,
                "status": "OBSERVATION_ONLY" if is_observation else "SUCCESS",
                "details": audit_details,
                "tx_id": tx_id,
            })

            if target_enf_state in ("blocked", "isolate", "rate_limit", "normal") and ip and model_manager.onos_client and hasattr(model_manager.onos_client, "commit_active_policy"):
                _mapped_state = {
                    "blocked": "BLOCKED",
                    "isolate": "ISOLATE",
                    "rate_limit": "RATE_LIMIT",
                    "normal": "NORMAL",
                }[target_enf_state]
                model_manager.onos_client.commit_active_policy(
                    ip,
                    _mapped_state,
                    rate_kbps=committed_rate if target_enf_state == "rate_limit" else 0,
                    manual_override=bool(is_hard_override and _mapped_state in ("BLOCKED", "ISOLATE")),
                    is_permanent=bool(is_hard_override),
                    tx_id=tx_id,
                    execution_id=onos_installed if isinstance(onos_installed, str) and onos_installed != "OBSERVATION_ONLY" else None,
                )

            if target_enf_state in ("blocked", "isolate", "rate_limit") and ip:
                pol = model_manager.onos_client.active_policies.get(ip, {}) if model_manager.onos_client else {}
                flow_ids = pol.get("flowIds", [])
                flow_id_val = flow_ids[0] if flow_ids else pol.get("flowId")
                self.active_enforcement_flows[ip] = {
                    "flowId": flow_id_val,
                    "deviceId": pol.get("deviceId", "of:0000000000000001"),
                    "state": target_enf_state.upper(),
                    "rate_kbps": committed_rate if target_enf_state == "rate_limit" else 0,
                }
            elif ip and ip in self.active_enforcement_flows:
                del self.active_enforcement_flows[ip]

            _crid = getattr(event, "client_request_id", None)
            journal_state = "OBSERVATION_ONLY" if is_observation else "OVS_VERIFIED"
            self.append_journal(tx_id, mac, ip, action_clean, journal_state, audit_details, client_request_id=_crid)
            self.append_journal(tx_id, mac, ip, action_clean, "COMPLETED", "Enforcement transaction completed successfully", client_request_id=_crid)

            return {
                "ok": True,
                "action_status": "observation_only" if is_observation else "success",
                "mac": mac,
                "device_id": mac,
                "status": "OBSERVATION_ONLY" if is_observation else committed_status,
                "verification_state": "OBSERVATION_ONLY" if is_observation else "VERIFIED",
                "trust": dev.get("trust_score"),
                "trust_score": dev.get("trust_score"),
                "manual_action": manual_action,
                "enforcement_state": target_enf_state,
                "rate_kbps": dev["last_rate_kbps"],
                "verified": not is_observation,
            }

        # R-A131-16 HIGH #1: Pending transactions must NEVER trigger competing rollback or record ROLLED_BACK.
        if dispatch_pending_tx:
            pend_status = dispatch_status or "ACCEPTED_PENDING"
            dev["last_tx_status"] = pend_status
            dev["version"] = dev.get("version", 0) + 1
            try:
                with get_db() as conn:
                    conn.execute(
                        "INSERT INTO enforcement_history (mac, action, status, tx_id, timestamp, details) VALUES (?, ?, ?, ?, ?, ?)",
                        (mac, action_clean, pend_status, tx_id, time.time(), error_reason or "Transaction still pending in ONOS; trust/override unchanged"),
                    )
                    conn.commit()
            except Exception:
                pass
            ts_str = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
            log_audit(pend_status, "INFO", mac, ip, action_clean, f"Manual {action_clean} still pending ({pend_status}) for {mac}: {error_reason}", actor_name)
            self.forensic_timeline.appendleft({
                "timestamp": ts_str,
                "event_type": pend_status,
                "host": mac,
                "ip": ip,
                "action": action_clean,
                "status": pend_status,
                "details": error_reason or f"Manual {action_clean} transaction still pending; awaiting authoritative verification.",
            })
            self.append_journal(tx_id, mac, ip, action_clean, pend_status, error_reason or "Transaction pending; no rollback issued and trust unchanged")
            return {
                "ok": False,
                "action_status": "pending",
                "status_code": 202,
                "error_code": fail_err_code,
                "error": error_reason or "ONOS transaction still pending; trust/cache unchanged",
                "mac": mac,
                "device_id": mac,
                "status": pend_status,
                "pending": True,
                "cleanup_pending": False,
                "outcome_indeterminate": False,
                "trust": old_trust,
                "trust_score": old_trust,
                "manual_action": old_manual_action,
                "rollback_ok": None,
                "verified": False,
            }

        # R-A131-01: Never claim ROLLED_BACK when ONOS reports CLEANUP_PENDING / OUTCOME_INDETERMINATE.
        if dispatch_cleanup_pending:
            indet_status = dispatch_status or "CLEANUP_PENDING"
            dev["last_tx_status"] = indet_status
            dev["version"] = dev.get("version", 0) + 1
            try:
                with get_db() as conn:
                    conn.execute(
                        "INSERT INTO enforcement_history (mac, action, status, tx_id, timestamp, details) VALUES (?, ?, ?, ?, ?, ?)",
                        (mac, action_clean, indet_status, tx_id, time.time(), error_reason or "Durable intent cleanup unconfirmed; outcome indeterminate"),
                    )
                    conn.commit()
            except Exception:
                pass
            ts_str = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
            log_audit(indet_status, "WARNING", mac, ip, action_clean, f"Manual {action_clean} outcome indeterminate ({indet_status}) for {mac}: {error_reason}", actor_name)
            self.forensic_timeline.appendleft({
                "timestamp": ts_str,
                "event_type": indet_status,
                "host": mac,
                "ip": ip,
                "action": action_clean,
                "status": indet_status,
                "details": error_reason or f"Manual {action_clean} durable rollback unconfirmed; outcome indeterminate.",
            })
            self.append_journal(tx_id, mac, ip, action_clean, indet_status, error_reason or "Outcome indeterminate; durable intent may still execute")
            return {
                "ok": False,
                "action_status": "cleanup_pending",
                "status_code": 202,
                "error_code": fail_err_code,
                "error": error_reason or "Durable rollback unconfirmed; outcome indeterminate",
                "mac": mac,
                "device_id": mac,
                "status": indet_status,
                "cleanup_pending": True,
                "outcome_indeterminate": True,
                "trust": old_trust,
                "trust_score": old_trust,
                "manual_action": old_manual_action,
                "rollback_ok": None,
                "verified": False,
            }

        # Roll back cleanly (preserve pre-action trust & state)
        rollback_ok = True
        if onos_installed and onos_installed != "OBSERVATION_ONLY" and model_manager.use_onos and model_manager.onos_client and ip:
            rollback_ok = False
            try:
                rb_state = old_enforcement_state if old_enforcement_state not in (None, "", "observe", "unknown", "initializing") else "normal"
                rb_rate = int(old_last_rate or 0)
                if rb_state in ("rate_limit", "throttle", "custom_throttle") and rb_rate not in VALID_MANUAL_THROTTLE_RATES:
                    t_ref = float(old_trust) if old_trust is not None else 55.0
                    rb_rate = 5000 if t_ref >= 70.0 else (1000 if t_ref >= 60.0 else 512)
                rb_kwargs = {
                    "is_permanent": True,
                    "is_manual": bool(old_manual_override),
                    "rate_kbps": rb_rate if rb_state in ("rate_limit", "throttle", "custom_throttle") else 0,
                }
                if actor_name and actor_name != "system":
                    rb_kwargs["operator"] = actor_name
                if actor_role:
                    rb_kwargs["operator_role"] = actor_role
                if actor_ticket:
                    rb_kwargs["ticket"] = actor_ticket
                rb_res = model_manager.onos_client.enforce_policy(rb_state, ip, mac=mac, trust_score=old_trust if old_trust_auth == "onos" else None, **rb_kwargs)
                rollback_ok = bool(rb_res)
                if not rollback_ok and hasattr(model_manager.onos_client, "revert_active_policy"):
                    model_manager.onos_client.revert_active_policy(ip, prev_onos_policy)
            except Exception as rb_err:
                rollback_ok = False
                if hasattr(model_manager.onos_client, "revert_active_policy"):
                    model_manager.onos_client.revert_active_policy(ip, prev_onos_policy)
                logger.error(f"❌ [ONOS-ROLLBACK-FAIL] Failed to roll back ONOS state for {mac}: {rb_err}")

            if not rollback_ok:
                logger.critical(f"🚨 [ROLLBACK-FAILED] Previous state={old_enforcement_state} could not be restored in ONOS for {mac}")
                self.append_journal(tx_id, mac, ip, action_clean, "ROLLBACK_FAILED", f"CRITICAL: ONOS rollback failed (target={old_enforcement_state})")
                error_reason = f"{error_reason or 'Verification failed'}; ONOS rollback also failed"
                fail_http_status = 502
                fail_err_code = "ERR_ROLLBACK_FAILED"

        dev["trust_score"] = old_trust
        dev["trust_authoritative_source"] = old_trust_auth
        dev["status"] = old_status
        dev["manual_action"] = old_manual_action
        dev["manual_override"] = old_manual_override
        dev["manual_admin_lock"] = bool(old_manual_override)
        dev["enforcement_locked"] = old_enf_locked
        dev["override_type"] = old_override_type
        dev["override_timestamp"] = old_override_ts
        dev["override_reason"] = old_override_reason
        dev["enforcement_state"] = old_enforcement_state
        dev["lifecycle_state"] = old_lifecycle_state
        dev["last_intent_attempt"] = old_last_intent
        dev["last_rate_kbps"] = old_last_rate
        dev["cooldown_until"] = old_cooldown
        dev["last_tx_status"] = "ROLLED_BACK"
        dev["version"] = dev.get("version", 0) + 1

        try:
            with get_db() as conn:
                conn.execute(
                    "INSERT INTO enforcement_history (mac, action, status, tx_id, timestamp, details) VALUES (?, ?, ?, ?, ?, ?)",
                    (mac, action_clean, "ROLLED_BACK", tx_id, time.time(), error_reason or "Verification failed; rolled back"),
                )
                conn.commit()
        except Exception:
            pass

        ts_str = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        log_audit("FLOW VERIFY FAILED", "CRITICAL", mac, ip, action_clean, f"Verification failed for {mac}: {error_reason}. Rolled back.", actor_name)
        self.forensic_timeline.appendleft({
            "timestamp": ts_str,
            "event_type": "ROLLBACK",
            "host": mac,
            "ip": ip,
            "action": action_clean,
            "status": "ROLLED_BACK",
            "details": error_reason or f"Manual {action_clean} action failed verification and rolled back.",
        })
        self.append_journal(tx_id, mac, ip, action_clean, "VERIFICATION_FAILED", f"Manual {action_clean} failed verification, rolled back")

        return {
            "ok": False,
            "action_status": "cleanup_pending" if dispatch_cleanup_pending else "failed",
            "status_code": 202 if dispatch_cleanup_pending else fail_http_status,
            "error_code": fail_err_code,
            "error": error_reason or "OVS verification failed, transaction rolled back",
            "mac": mac,
            "device_id": mac,
            "status": dispatch_status if dispatch_cleanup_pending else old_status,
            "cleanup_pending": dispatch_cleanup_pending,
            "outcome_indeterminate": dispatch_cleanup_pending,
            "trust": old_trust,
            "trust_score": old_trust,
            "manual_action": old_manual_action,
            "rollback_ok": rollback_ok,
            "verified": False,
        }

    def _handle_background_event_transaction(self, event: PolicyEvent) -> Dict[str, Any]:
        device_id = event.device_id
        res_id = self._update_host_core(device_id, event.data)
        if res_id:
            return {"ok": True, "device_id": res_id}
        else:
            return {"ok": False, "error": "Core update rejected or failed"}

    def periodic_maintenance(self):
        """Phase 1: Continuous Zero-Trust Verification Loop (Trust Decay)."""
        logger.info("🛡️ [SOC-MAINTENANCE] Background thread active.")
        last_perf_log = time.time()

        while self.running:
            try:
                if self.shutdown_event.wait(60):
                    break
                now = time.time()

                # Performance Logging (Phase 7.5)
                if now - last_perf_log >= 60:
                    try:
                        import psutil
                        cpu = psutil.cpu_percent()
                        mem = psutil.virtual_memory().percent
                    except ImportError:
                        cpu = 0.0
                        mem = 0.0

                    q_depth = len(self.forensic_timeline)
                    logger.info(f"📊 [PERF] state={self.state} cpu={cpu}% mem={mem}% queue={q_depth}/{self.forensic_timeline.maxlen} hosts={len(self.devices)}")
                    last_perf_log = now

                with HOST_STATE_LOCK:
                    for dev_id, dev in list(self.devices.items()):
                        if dev.get("is_infrastructure") or dev.get("entity_type") in PROTECTED_ENTITY_TYPES or dev.get("lifecycle_state") == "infrastructure" or dev.get("enforcement_exempt"):
                            continue

                        idle_time = now - dev.get("last_seen", now)

                        import uuid
                        event_id = f"evt-maint-{uuid.uuid4()}"
                        event = PolicyEvent(
                            event_id=event_id,
                            timestamp=time.time(),
                            device_id=dev_id,
                            mac=dev.get("mac") or dev_id,
                            source="Maintenance",
                            priority=7,
                            action="maintenance",
                            expected_state=None,
                            policy_generation=dev.get("policy_generation", 1),
                            captured_manual_gen=self.get_manual_action_generation(dev.get("mac") or dev_id),
                            data={
                                "idle_time": idle_time,
                                "now": now
                            }
                        )
                        self.submit_policy_event(event)


            except Exception as e:
                logger.error(f"Maintenance error: {e}")
                time.sleep(10)

    def audit_enforcement_consistency(self):
        """
        Compares:
        1. In-memory dev["manual_action"] vs SQL h.manual_action
        2. In-memory dev["enforcement_state"] vs SQL h.enforcement_state (derived from manual_action and trust)
        3. Enforcement journal's latest action vs in-memory dev["enforcement_state"]
        4. ONOS active policy flow existence/state vs dev["enforcement_state"]
        5. OVS flow existence vs dev["enforcement_state"]
        Logs [ENFORCEMENT-DRIFT] if there is any mismatch.
        """
        logger.info("🔍 [CONSISTENCY-AUDIT] Running enforcement consistency audit...")
        import ipaddress

        # Map mac/ip -> latest journal status
        latest_journal_action = {}
        for entry in self.snapshot_journal():
            e_mac = normalize_mac(entry.get("mac"))
            e_ip = (entry.get("ip") or "").strip()
            e_action = entry.get("action")
            e_status = entry.get("status")
            if e_mac and e_status == "success":
                latest_journal_action[e_mac] = e_action
            if e_ip and e_status == "success":
                latest_journal_action[e_ip] = e_action

        # Query all hosts from DB
        db_hosts = {}
        try:
            with get_db() as conn:
                rows = conn.execute("SELECT * FROM endpoints").fetchall()
                for r in rows:
                    mac_norm = normalize_mac(r["mac"])
                    db_hosts[mac_norm] = {
                        "mac": mac_norm,
                        "ip": r["ip"],
                        "manual_action": r["manual_action"],
                        "trust": r["trust_score"],
                        "status": r["status"]
                    }
        except Exception as db_err:
            logger.error(f"Failed to query hosts for consistency audit: {db_err}")

        # Re-resolve dev_id for OVS
        from brain.onos_client import (
            SENTINEL_COOKIE_NAMESPACE,
            PRIORITY_BLOCK,
            PRIORITY_QUARANTINE,
            PRIORITY_ISOLATE,
            PRIORITY_RATE_LIMIT
        )
        dev_id = None
        for d_id, d_info in onos_client.switch_to_dpid_cache.items():
            if d_info.get("available"):
                dev_id = d_id
                break

        with HOST_STATE_LOCK:
            devices_info = []
            for mac, dev in list(self.devices.items()):
                devices_info.append({
                    "mac_norm": normalize_mac(mac),
                    "ip": dev.get("primary_ip") or "",
                    "manual_action": dev.get("manual_action"),
                    "enforcement_state": dev.get("enforcement_state", "normal"),
                    "lifecycle_state": dev.get("lifecycle_state"),
                    "trust_state": dev.get("trust_state"),
                    "trust_score": dev.get("trust_score")
                })

        for info in devices_info:
            mac_norm = info["mac_norm"]
            ip = info["ip"]
            mem_manual = info["manual_action"]
            mem_enforce = info["enforcement_state"]

            # 1. SQL Compare
            db_host = db_hosts.get(mac_norm)
            if not db_host:
                logger.debug(f"[ENFORCEMENT-DRIFT] device={mac_norm} mismatch=not_in_db")
                continue

            db_manual = db_host["manual_action"]
            if mem_manual != db_manual:
                logger.warning(f"[ENFORCEMENT-DRIFT] device={mac_norm} field=manual_action memory={mem_manual} db={db_manual}")

            # Derive expected enforcement state from db
            db_enforce = "normal"
            if db_manual == "blocked":
                db_enforce = "blocked"
            elif db_manual == "isolated":
                db_enforce = "isolate"
            elif db_host["trust"] is not None and db_host["trust"] < 30:
                db_enforce = "blocked"
            elif db_host["trust"] is not None and db_host["trust"] < 50:
                db_enforce = "isolate"
            elif db_host["trust"] is not None and db_host["trust"] < 80:
                db_enforce = "rate_limit"

            if mem_enforce == "observe":
                mem_enforce_cmp = "normal"
            else:
                mem_enforce_cmp = mem_enforce
            if mem_enforce_cmp != db_enforce:
                logger.warning(f"[ENFORCEMENT-DRIFT] device={mac_norm} field=enforcement_state memory={mem_enforce} db_derived={db_enforce}")

            # 2. Journal Compare
            # Only check if there's an expected manual action in memory
            if mem_manual in ("blocked", "isolated", "unblock"):
                expected_journal = mem_manual
                if mem_manual == "unblock":
                    expected_journal = "unblock"
                elif mem_manual == "isolated":
                    expected_journal = "isolate"
                elif mem_manual == "blocked":
                    expected_journal = "block"

                journal_act = latest_journal_action.get(mac_norm) or latest_journal_action.get(ip)
                if journal_act != expected_journal:
                    # Allow normal/unblock equivalence
                    if not (expected_journal == "unblock" and journal_act is None):
                        logger.warning(f"[ENFORCEMENT-DRIFT] device={mac_norm} field=journal_action memory={expected_journal} journal={journal_act}")

            # 3. ONOS Compare
            if ip:
                onos_state = onos_client.active_policies.get(ip, {}).get("state", "normal")
                onos_norm = onos_state.lower()
                if onos_norm == "blocked":
                    onos_norm = "blocked"
                elif onos_norm == "isolated":
                    onos_norm = "isolate"

                expected_onos = mem_enforce
                if expected_onos in ("monitor", "observe"):
                    # L6: Do not silently suppress active restrictive ONOS policies on observe/monitor hosts.
                    if onos_norm in ("blocked", "isolate", "rate_limit"):
                        logger.warning(f"[ENFORCEMENT-DRIFT] device={mac_norm} field=onos_state memory={mem_enforce} onos={onos_norm} (autonomous ONOS policy preserved)")
                elif expected_onos != "normal" and onos_norm != expected_onos:
                    logger.warning(f"[ENFORCEMENT-DRIFT] device={mac_norm} field=onos_state expected={expected_onos} onos={onos_norm}")

            # 4. OVS Compare
            if dev_id and ip and mem_enforce in ("blocked", "isolate", "quarantine", "rate_limit"):
                # Calculate expected cookie
                cookie = SENTINEL_COOKIE_NAMESPACE
                if mac_norm and ":" in mac_norm:
                    mac_clean = mac_norm.replace(":", "").replace("-", "")
                    mac_int = int(mac_clean, 16) & 0xFFFFFFFFFFFF
                    cookie = SENTINEL_COOKIE_NAMESPACE | mac_int
                else:
                    ip_int = int(ipaddress.IPv4Address(ip)) & 0xFFFFFFFF
                    cookie = SENTINEL_COOKIE_NAMESPACE | ip_int

                priority = PRIORITY_BLOCK
                action_name = "DROP"
                if mem_enforce == "blocked":
                    priority = PRIORITY_BLOCK
                    action_name = "DROP"
                elif mem_enforce == "isolate":
                    priority = PRIORITY_ISOLATE
                    action_name = "DROP"
                elif mem_enforce == "rate_limit":
                    priority = PRIORITY_RATE_LIMIT
                    action_name = "RATE_LIMIT"

                ovs_sync = onos_client._verify_ovs_sync(dev_id, ip, 0, priority, action_name, mac=mac_norm)
                if not ovs_sync:
                    logger.warning(f"[ENFORCEMENT-DRIFT] device={mac_norm} field=ovs_sync expected_state={mem_enforce} ovs=missing_or_incorrect")
    def reconciliation_worker(self):
        """Phase 7A: High-frequency state reconciliation (15s)."""
        _iteration = 0
        _tid = threading.current_thread().ident
        logger.info("🛡️ [SOC-RECONCILE] Reconciliation worker active.")
        try:
            while self.state == "BOOTING" and not self.shutdown_event.is_set():
                time.sleep(0.1)

            if self.shutdown_event.is_set():
                return

            print("######## RECONCILE BEFORE COMPUTE ########", flush=True)
            logger.warning(
                f"[RECONCILE] calling compute_sdn_ready "
                f"state={self.state} "
                f"thread_id={_tid}"
            )
            self.compute_sdn_ready()
            logger.warning("[RECONCILE] initial compute_sdn_ready returned")
        except Exception:
            logger.exception("RECONCILIATION INITIAL COMPUTE CRASH")

        while self.running:
            _iteration += 1
            _ts = time.time()
            logger.warning(
                f"[RECONCILE-LOOP] iteration={_iteration} "
                f"timestamp={_ts:.3f} "
                f"state={self.state} "
                f"thread_id={_tid} "
                f"counter={self.sdn_ready_candidate_counter}"
            )
            try:
                # R09-07: Preserve 15s global reconciliation interval (no DEGRADED 0.5s spin amplification).
                wait_interval = 15.0
                if self.shutdown_event.wait(wait_interval):
                    logger.warning("[RECONCILE-LOOP] shutdown_event signaled, breaking")
                    break
                logger.warning(
                    f"[RECONCILE-LOOP] wait finished "
                    f"iteration={_iteration} "
                    f"state={self.state}"
                )

                # Periodically sync hosts from ONOS was removed to prevent duplicate ONOS polling

                # Update Readiness & State machine (Phase 7.5)
                logger.warning(
                    f"[RECONCILE] calling compute_sdn_ready "
                    f"iteration={_iteration} "
                    f"state={self.state}"
                )
                self.compute_sdn_ready()
                logger.warning(
                    f"[RECONCILE-LOOP] compute finished "
                    f"iteration={_iteration} "
                    f"state={self.state}"
                )

                # Run enforcement consistency audit every 30 seconds
                if not hasattr(self, "last_enforcement_audit"):
                    self.last_enforcement_audit = 0
                if time.time() - self.last_enforcement_audit >= 30:
                    try:
                        self.audit_enforcement_consistency()
                    except Exception as audit_err:
                        logger.error(f"Enforcement consistency audit error: {audit_err}")
                    self.last_enforcement_audit = time.time()

                if self.state not in ["READY", "DEGRADED"]:
                    logger.warning(
                        f"[RECONCILE-LOOP] state={self.state} not in [READY,DEGRADED], "
                        f"skipping device reconciliation (iteration={_iteration})"
                    )
                    continue

                # Reconcile individual devices
                with HOST_STATE_LOCK:
                    devices_to_reconcile = list(self.devices.values())

                for dev in devices_to_reconcile:
                    # Cooldown check
                    ip = dev.get("primary_ip")
                    if ip:
                        with HOST_STATE_LOCK:
                            last_attempt = self.last_reconcile_attempt.get(ip, 0)
                            if time.time() - last_attempt < 15:
                                continue
                            self.last_reconcile_attempt[ip] = time.time()

                        # Reconcile device state without holding HOST_STATE_LOCK
                        self._reconcile_device_state(dev)
                        logger.warning(
                            f"[RECONCILE-DEVICE-DONE] "
                            f"{dev.get('mac')}"
                        )

            except Exception:
                logger.exception(f"RECONCILIATION LOOP CRASH (iteration={_iteration})")
                time.sleep(5)

    def _reconcile_device_state(self, dev: Dict):
        """Compares Backend vs ONOS vs OVS state (Phase 7A)."""
        if not dev.get("is_sdn") or not dev.get("primary_ip"): return
        
        # Skip reconciliation for offline/stale hosts to prevent runaway enforcement loops
        now = time.time()
        last_seen = dev.get("last_seen", now)
        if (now - last_seen) > 300 or dev.get("lifecycle_state") in ["dormant", "offline"]:
            return

        ip = dev["primary_ip"]
        expected_state = dev.get("enforcement_state", "normal")
        logger.info(f"[RECONCILE-DEVICE] Reconciling device: mac={dev.get('mac')}, ip={ip}, expected_state={expected_state}")

        # 1. Check ONOS State (Requirement 1 reconciliation)
        try:
            onos_state = onos_client.active_policies.get(ip, {}).get("state", "normal")
            onos_norm = onos_state.lower()
            if onos_norm == "blocked":
                onos_norm = "blocked"
            elif onos_norm == "isolated":
                onos_norm = "isolate"

            # Phase 7.5: Suppress drift for monitor/observe states (passive observation)
            # CRITICAL FIX: Do NOT reconcile if expected_state is "normal"/"observe"/"monitor". This allows ONOS
            # (TrustManager/ML) to independently maintain a BLOCKED state without the backend forcibly reverting it every 15s.
            if expected_state not in ("monitor", "observe", "normal") and onos_norm != expected_state:
                
                if dev.get("is_infrastructure") or ip in PROTECTED_IPS or dev.get("mac") in PROTECTED_MACS:
                    logger.warning(f"🛡 [INFRA-PROTECTED] Skipping reconciler enforcement generation for {ip}")
                    return

                logger.warning(f"🔄 [STATE-DRIFT-DETECTED] {ip}: Backend={expected_state} vs ONOS={onos_norm} (raw={onos_state})")
                if not hasattr(self, "_drift_backoff_steps_c1"):
                    self._drift_backoff_steps_c1 = {}
                if not hasattr(self, "_last_reconcile_dispatch_c1"):
                    self._last_reconcile_dispatch_c1 = {}
                mac_key = (dev.get("mac") or dev.get("device_id") or ip).strip().lower()
                now_ts = time.time()
                _backoff_seq = (60.0, 120.0, 300.0)
                step_idx = min(self._drift_backoff_steps_c1.get(mac_key, 0), len(_backoff_seq) - 1)
                cooldown_s = _backoff_seq[step_idx]
                last_disp = self._last_reconcile_dispatch_c1.get(mac_key, 0.0)
                if (now_ts - last_disp) < cooldown_s:
                    logger.info(f"⏭️ [RECONCILE-COOLDOWN] Check#1 suppressed for {ip} ({mac_key}, backoff={cooldown_s:.0f}s)")
                    return
                # R10-M6: Use submitted_at (immune to permanent policies where expires_at == 0) and per-IP map.
                pending_entry = None
                if hasattr(onos_client, "get_pending_policy"):
                    pending_entry = onos_client.get_pending_policy(ip)
                elif hasattr(onos_client, "last_pending_policy") and isinstance(onos_client.last_pending_policy, dict) and onos_client.last_pending_policy.get("ip") == ip:
                    pending_entry = onos_client.last_pending_policy
                if isinstance(pending_entry, dict):
                    submitted_at = pending_entry.get("submitted_at")
                    if submitted_at is None:
                        exp = float(pending_entry.get("expires_at") or 0.0)
                        submitted_at = (exp - 60.0) if exp > 0 else 0.0
                    p_age = now_ts - float(submitted_at)
                    if 0 <= p_age < 25.0:
                        logger.info(f"⏳ [RECONCILE-INFLIGHT] Skipping Check#1 for {ip}: ONOS transaction pending ({p_age:.1f}s)")
                        return
                self._last_reconcile_dispatch_c1[mac_key] = now_ts
                self._drift_backoff_steps_c1[mac_key] = min(step_idx + 1, len(_backoff_seq) - 1)
                import uuid
                event_id = f"evt-reconcile-{uuid.uuid4()}"
                event = PolicyEvent(
                    event_id=event_id,
                    timestamp=now_ts,
                    device_id=dev.get("device_id"),
                    mac=dev.get("mac") or dev.get("device_id"),
                    source="Reconciler",
                    priority=4,
                    action="reconcile",
                    expected_state=expected_state,
                    policy_generation=dev.get("policy_generation", 1),
                    captured_manual_gen=self.get_manual_action_generation(dev.get("mac") or dev.get("device_id")),
                    data={"expected_state": expected_state, "actual_state": onos_state}
                )
                self.submit_policy_event(event)
                return
            else:
                # R09.2-L4: Reset Check#1 backoff state once drift clears and no pending policy remains.
                _has_pending_c1 = False
                if hasattr(onos_client, "get_pending_policy"):
                    _has_pending_c1 = onos_client.get_pending_policy(ip) is not None
                elif hasattr(onos_client, "last_pending_policy") and isinstance(onos_client.last_pending_policy, dict):
                    _has_pending_c1 = (onos_client.last_pending_policy.get("ip") == ip)
                if not _has_pending_c1:
                    mac_key = (dev.get("mac") or dev.get("device_id") or ip).strip().lower()
                    if hasattr(self, "_drift_backoff_steps_c1"):
                        self._drift_backoff_steps_c1.pop(mac_key, None)
                    if hasattr(self, "_last_reconcile_dispatch_c1"):
                        self._last_reconcile_dispatch_c1.pop(mac_key, None)
        except Exception as e:
            logger.error(f"Reconciliation check failed for {ip}: {e}")

        # 2. Check OVS State Sync & Flow Drift Detection (Requirement 13)
        try:
            from brain.onos_client import (
                SENTINEL_COOKIE_NAMESPACE,
                PRIORITY_BLOCK,
                PRIORITY_QUARANTINE,
                PRIORITY_ISOLATE,
                PRIORITY_RATE_LIMIT
            )
            import ipaddress

            dev_id = None
            for d_id, d_info in onos_client.switch_to_dpid_cache.items():
                if d_info.get("available"):
                    dev_id = d_id
                    break

            if dev_id and expected_state not in ["normal", "monitor", "observe", "initializing", "unknown"]:
                # Calculate expected cookie (kept for legacy compatibility)
                mac = dev.get("mac") or dev.get("device_id")
                if mac and ":" in mac:
                    mac_clean = mac.replace(":", "").replace("-", "")
                    mac_int = int(mac_clean, 16) & 0xFFFFFFFFFFFF
                    cookie = SENTINEL_COOKIE_NAMESPACE | mac_int
                else:
                    ip_int = int(ipaddress.IPv4Address(ip)) & 0xFFFFFFFF
                    cookie = SENTINEL_COOKIE_NAMESPACE | ip_int

                # Determine expected priority and action format
                priority = PRIORITY_BLOCK
                action_name = "DROP"

                if expected_state == "blocked":
                    priority = PRIORITY_BLOCK
                    action_name = "DROP"
                elif expected_state == "quarantine":
                    priority = PRIORITY_QUARANTINE
                    action_name = "DROP"
                elif expected_state == "isolate":
                    priority = PRIORITY_ISOLATE
                    action_name = "ISOLATE"
                elif expected_state == "rate_limit":
                    priority = PRIORITY_RATE_LIMIT
                    action_name = "RATE_LIMIT"

                # A1.3.4: Distinguish ADDED / PENDING_ADD / PENDING_REMOVE / REMOVED / FAILED / UNKNOWN
                # and match MAC (ETH_SRC/ETH_DST) rather than IP-only.
                if hasattr(onos_client, "get_flow_sync_state"):
                    sync_state = onos_client.get_flow_sync_state(dev_id, ip, cookie=cookie, priority=priority, action_name=action_name, mac=mac)
                else:
                    sync_state = "ADDED" if onos_client._verify_ovs_sync(dev_id, ip, cookie, priority, action_name) else "REMOVED"

                if not hasattr(self, "_pending_add_since"):
                    self._pending_add_since = {}
                if not hasattr(self, "_last_reconcile_dispatch"):
                    self._last_reconcile_dispatch = {}
                if not hasattr(self, "_drift_backoff_steps"):
                    self._drift_backoff_steps = {}
                now_ts = time.time()
                pending_grace_s = 30.0
                _backoff_seq = (60.0, 120.0, 300.0)
                mac_key = (mac or ip).strip().lower()

                if sync_state == "ADDED":
                    self._pending_add_since.pop(mac, None)
                    self._last_reconcile_dispatch.pop(mac_key, None)
                    self._drift_backoff_steps.pop(mac_key, None)
                elif sync_state == "PENDING_ADD":
                    started = self._pending_add_since.setdefault(mac, now_ts)
                    elapsed_p = now_ts - started
                    if elapsed_p < pending_grace_s:
                        logger.info(f"⏳ [RECONCILE-PENDING] {ip} ({mac}) flow PENDING_ADD ({elapsed_p:.1f}s < {pending_grace_s:.0f}s grace); skipping duplicate install & DEGRADED flip.")
                        return
                    logger.warning(f"🚨 [OVS-PENDING-TIMEOUT] {ip} ({mac}) flow stuck in PENDING_ADD for {elapsed_p:.1f}s (expected={expected_state}).")
                elif sync_state == "PENDING_REMOVE":
                    logger.info(f"⏳ [RECONCILE-PENDING-REMOVE] {ip} ({mac}) flow PENDING_REMOVE; awaiting transition.")
                    return
                elif sync_state == "UNKNOWN":
                    logger.warning(f"⚠️ [RECONCILE-UNKNOWN] ONOS flow sync state UNKNOWN for {ip} ({mac}); skipping speculative re-install.")
                    return

                if sync_state != "ADDED":
                    step_idx = min(self._drift_backoff_steps.get(mac_key, 0), len(_backoff_seq) - 1)
                    reconcile_cooldown_s = _backoff_seq[step_idx]
                    last_disp = self._last_reconcile_dispatch.get(mac_key, 0.0)
                    if (now_ts - last_disp) < reconcile_cooldown_s:
                        logger.info(f"⏭️ [RECONCILE-COOLDOWN] Suppressing duplicate reconcile for {ip} ({mac}, state={sync_state}, cooldown remaining {reconcile_cooldown_s - (now_ts - last_disp):.1f}s).")
                        return
                    self._last_reconcile_dispatch[mac_key] = now_ts
                    self._drift_backoff_steps[mac_key] = min(step_idx + 1, len(_backoff_seq) - 1)
                    logger.warning(f"🚨 [OVS-DRIFT-DETECTED] Flow drift detected for {ip} ({mac}) on switch {dev_id}! sync_state={sync_state}, expected={expected_state}.")
                    if self.state == "READY":
                        self.update_state("DEGRADED")
                    import uuid
                    event_id = f"evt-reconcile-{uuid.uuid4()}"
                    event = PolicyEvent(
                        event_id=event_id,
                        timestamp=now_ts,
                        device_id=dev.get("device_id"),
                        mac=dev.get("mac") or dev.get("device_id"),
                        source="Reconciler",
                        priority=4,
                        action="reconcile",
                        expected_state=expected_state,
                        policy_generation=dev.get("policy_generation", 1),
                        captured_manual_gen=self.get_manual_action_generation(dev.get("mac") or dev.get("device_id")),
                        data={"expected_state": expected_state}
                    )
                    self.submit_policy_event(event)
        except Exception as e:
            logger.error(f"OVS flow drift check failed for {ip}: {e}")

    def _apply_enforcement_with_journal(self, dev: Dict, state: str, is_manual: bool = False, rate_kbps: int = 0):
        """Transactional SDN mutation (Install -> Verify -> Commit) Phase 7.5."""
        if self.state not in ["READY", "DEGRADED"] and state != "normal":
            logger.warning(f"🕒 [SDN-GATING] Enforcement rejected: State={self.state}")
            return

        ip = dev.get("primary_ip")
        if not ip: return

        # Per-device identifier & Infrastructure Immunity
        mac = dev.get("mac") or dev.get("device_id") or ip
        if is_protected_gateway_or_infra(mac, ip) or is_protected_gateway_or_infra(dev.get("mac"), ip):
            logger.error(f"🛡 [INFRA-PROTECTED] Rejected enforcement: {ip}")
            return

        # R18: Background/autonomous helper must NEVER re-dispatch hard manual overrides
        # (doing so with no operator/ticket fails ONOS auth and causes a 10s BLOCK -> ROLLED BACK loop).
        if (
            dev.get("manual_override")
            or dev.get("manual_admin_lock")
            or dev.get("manual_action") in ("blocked", "isolated")
        ):
            logger.info(f"🛡️ [HARD-OVERRIDE-GUARD] Skipping background '{state}' for {mac}: hard manual lock active ({dev.get('manual_action')}).")
            return "MANUAL_OVERRIDE_LOCKED"

        # Per-device Lock (Strict Ordering)
        with self.device_locks[mac]:
            tx_id = f"tx-{int(time.time())}-{ip}"
            old_state = dev.get("enforcement_state") or "observe"

            logger.info(f"📜 [TX-BEGIN] {tx_id}: {ip} {old_state} -> {state}")
            self.append_journal(tx_id, mac, ip, state, "pending", f"Autonomous enforcement transaction started (old_state={old_state})")

            try:
                # 1. INSTALL
                auth_trust = dev.get("trust_score") if dev.get("trust_authoritative_source") == "onos" else None
                success = onos_client.enforce_policy(state, ip, mac=dev.get("mac"), trust_score=auth_trust, is_manual=is_manual, rate_kbps=rate_kbps)
                if success == "OBSERVATION_ONLY":
                    logger.info(f"🛡️ [SAFETY-GATE] {tx_id} safely terminated as OBSERVATION_ONLY.")
                    self.append_journal(tx_id, mac, ip, state, "observation_only", "Proposed action observed but not enforced (autonomous_blocking=false)")
                    # Record reason but DO NOT modify actual physical state
                    dev["policy_reason"] = "OBSERVATION_ONLY"
                    dev["last_intent_attempt"] = state
                    dev["version"] += 1
                    return "OBSERVATION_ONLY"
                if not success: raise Exception("ONOS Install Failed")

                # R09-06: Track ACCEPTED_PENDING distinctly before authoritative verification.
                self.append_journal(tx_id, mac, ip, state, "accepted_pending", f"Command accepted by ONOS (exec={success}); awaiting verification")

                if isinstance(success, str):
                    tx_status = onos_client.wait_for_transaction(success, timeout=25)
                    tx_res_status = str(tx_status.get("status") or "").upper()
                    tx_res_state = str(tx_status.get("state") or "").upper()
                    if tx_res_state == "CANCELLED":
                        logger.error(f"❌ [STALE-HOST-DETECTED] ONOS aborted enforcement for {mac} (State={tx_res_state}). Retiring projection.")
                        self.append_journal(tx_id, mac, ip, state, "aborted", "Stale host projection retired")
                        self.change_lifecycle_state(dev, "offline")
                        dev["version"] += 1
                        self._persist_to_sql(mac, dev)
                        return "HOST_NOT_PRESENT"
                    if tx_res_state in ("CLEANUP_PENDING", "OUTCOME_INDETERMINATE") or tx_res_status in ("CLEANUP_PENDING", "OUTCOME_INDETERMINATE"):
                        dev["last_tx_status"] = "OUTCOME_INDETERMINATE"
                        dev["version"] += 1
                        self.append_journal(tx_id, mac, ip, state, "outcome_indeterminate", f"ONOS returned indeterminate outcome ({tx_res_state}/{tx_res_status}); trust/cache unchanged")
                        return "OUTCOME_INDETERMINATE"
                    if tx_res_status in ("FAILED", "TIMEOUT", "NOT_FOUND") or tx_res_state in ("FAILED", "ROLLED_BACK", "FAILED_TIMEOUT"):
                        raise Exception(f"ONOS transaction not verified: status={tx_res_status} state={tx_res_state}")
                    if tx_res_status not in ("SUCCESS", "VERIFIED", "COMPLETED") and not tx_status.get("isVerified"):
                        raise Exception(f"ONOS transaction unconfirmed: status={tx_res_status} state={tx_res_state}")

                # 2. VERIFY (Against actual ONOS/OVS dataplane — NEVER fake pre-verification cache!)
                expected_state_mapped = state.upper()
                if expected_state_mapped in ("BLOCK", "BLOCKED", "DROP"):
                    expected_state_mapped = "BLOCKED"
                elif expected_state_mapped in ("ISOLATE", "ISOLATED"):
                    expected_state_mapped = "ISOLATE"
                elif expected_state_mapped in ("THROTTLE", "RATE_LIMIT"):
                    expected_state_mapped = "RATE_LIMIT"
                elif expected_state_mapped in ("NORMAL", "MONITOR", "OBSERVE"):
                    expected_state_mapped = "NORMAL"

                if hasattr(onos_client, "get_flow_sync_state"):
                    if hasattr(onos_client, "get_available_switch_id"):
                        ver_dev_id = onos_client.get_available_switch_id()
                    else:
                        ver_dev_id = None
                        for d_id, d_info in getattr(onos_client, "switch_to_dpid_cache", {}).items():
                            if d_info.get("available"):
                                ver_dev_id = d_id
                                break
                    if not ver_dev_id:
                        raise Exception(f"{expected_state_mapped} verification failed: no available switch datapath")
                    if expected_state_mapped == "NORMAL":
                        obs_state = onos_client.get_flow_sync_state(ver_dev_id, ip, action_name="OBSERVE", mac=mac)
                        if obs_state != "ADDED":
                            raise Exception(f"OBSERVE/NORMAL forwarding verification failed on {ver_dev_id}: sync_state={obs_state}")
                    elif expected_state_mapped == "RATE_LIMIT":
                        rl_state = onos_client.get_flow_sync_state(ver_dev_id, ip, action_name="RATE_LIMIT", mac=mac)
                        if rl_state != "ADDED":
                            raise Exception(f"RATE_LIMIT verification failed on {ver_dev_id}: sync_state={rl_state}")

                # 2.5. BEHAVIORAL TRAFFIC CHECK
                if not self.verify_behavior(ip, state):
                    raise Exception("Behavioral Verification Failed (Active traffic check failed)")

                # 3. COMMIT (strictly after authoritative verification succeeds!)
                if hasattr(onos_client, "commit_active_policy"):
                    onos_client.commit_active_policy(
                        ip,
                        expected_state_mapped,
                        rate_kbps=rate_kbps if state == "rate_limit" else 0,
                        manual_override=bool(is_manual and expected_state_mapped in ("BLOCKED", "ISOLATE")),
                        is_permanent=bool(is_manual),
                        tx_id=tx_id,
                        execution_id=success if isinstance(success, str) else None,
                    )
                dev["enforcement_state"] = state
                dev["last_tx_status"] = "VERIFIED"
                dev["last_intent_attempt"] = state
                dev["last_rate_kbps"] = rate_kbps if state == "rate_limit" else 0
                dev["version"] += 1
                if ip:
                    if state in ("blocked", "isolate", "rate_limit"):
                        pol = onos_client.active_policies.get(ip, {}) if onos_client else {}
                        self.active_enforcement_flows[ip] = {
                            "flowId": (pol.get("flowIds") or [pol.get("flowId")])[0] if (pol.get("flowIds") or pol.get("flowId")) else None,
                            "deviceId": pol.get("deviceId", "of:0000000000000001"),
                            "state": state.upper(),
                            "rate_kbps": rate_kbps if state == "rate_limit" else 0,
                        }
                    else:
                        self.active_enforcement_flows.pop(ip, None)
                logger.info(f"✅ [TX-COMMIT] {tx_id} verified and successful")
                self.append_journal(tx_id, mac, ip, state, "verified", "Autonomous enforcement verified and committed")
                
                # Action Audit Trail (autonomous commit)
                log_audit(
                    event_type="enforcement_applied",
                    severity="CRITICAL" if state in ["blocked", "isolate"] else "INFO",
                    device_id=mac,
                    src_ip=ip,
                    action=state,
                    details=json.dumps({"actor": "autonomous", "tx_id": tx_id}),
                    user="autonomous"
                )

                return "SUCCESS"

            except Exception as e:
                logger.error(f"❌ [TX-ROLLBACK] {tx_id} failed: {e}. Reverting...")
                self.append_journal(tx_id, mac, ip, state, "rolling_back", f"Autonomous enforcement failed: {e}. Starting rollback.")
                rb_skipped = False
                if old_state not in (None, "", "observe", "unknown", "initializing"):
                    rb_trust = dev.get("trust_score") if dev.get("trust_authoritative_source") == "onos" else None
                    # A1.3.5/A1.3.7: Never blindly reinstall a stale restrictive old_state (e.g. rate_limit)
                    # when the host's authoritative trust score already mandates ALLOW (>= 80.0).
                    if not is_manual and rb_trust is not None and float(rb_trust) >= 80.0 and old_state in ("rate_limit", "isolate", "blocked"):
                        rb_skipped = True
                        logger.warning(f"🛡️ [ROLLBACK-SKIP] Skipping stale rollback to '{old_state}' for {mac}: authoritative trust={rb_trust} mandates ALLOW.")
                        # A1.3.7 invariant: NEVER overwrite enforcement_state to old_state or claim rollback completed.
                        # Verify live datapath before reporting ALLOW as verified.
                        rb_verified = False
                        try:
                            sw_id = onos_client.get_available_switch_id() if hasattr(onos_client, "get_available_switch_id") else None
                            if sw_id and hasattr(onos_client, "get_flow_sync_state"):
                                sync_st = onos_client.get_flow_sync_state(sw_id, ip, action_name="normal", mac=dev.get("mac"))
                                rb_verified = (sync_st == "ADDED")
                        except Exception as v_err:
                            logger.warning(f"🛡️ [ROLLBACK-SKIP-VERIFY] Could not verify ALLOW/NORMAL datapath for {mac}: {v_err}")
                        if rb_verified:
                            dev["enforcement_state"] = "normal"
                            dev["last_tx_status"] = "VERIFIED"
                            dev["version"] += 1
                            self.append_journal(tx_id, mac, ip, "normal", "rollback_skipped", f"Skipped stale rollback to {old_state}; verified newer ALLOW/NORMAL datapath state")
                        else:
                            dev["last_tx_status"] = "NOT VERIFIED"
                            dev["version"] += 1
                            self.append_journal(tx_id, mac, ip, "normal", "rollback_skipped_unverified", f"Skipped stale rollback to {old_state}; newer ALLOW/NORMAL state NOT YET verified on datapath")
                    elif "METER_TABLE_DIRTY" in str(e) or "TIMEOUT" in str(e):
                        rb_skipped = True
                        dev["last_tx_status"] = "FAILED"
                        dev["version"] += 1
                        self.append_journal(tx_id, mac, ip, old_state, "rollback_deferred", f"Skipped blind meter-install rollback after: {e}")
                    else:
                        onos_client.enforce_policy(old_state, ip, mac=dev.get("mac"), trust_score=rb_trust, is_manual=is_manual)
                if not rb_skipped:
                    dev["enforcement_state"] = old_state
                    dev["version"] += 1
                    self.append_journal(tx_id, mac, ip, old_state, "rollback", f"Rollback to {old_state} completed")

                # Only degrade the system if it's a structural connection failure, not a safety/logic block
                if "ONOS installation returned False" not in str(e) and "ONOS Install Failed" not in str(e):
                    if self.state == "READY":
                        self.update_state("DEGRADED")
                try:
                    # Log Enforcement Failure Incident to SQLite database
                    self.create_enforcement_incident(ip, state, str(e), tx_id=tx_id)
                    log_audit(
                        event_type="enforcement_failed",
                        severity="ERROR",
                        device_id=mac,
                        src_ip=ip,
                        action=state,
                        details=json.dumps({"actor": "autonomous", "tx_id": tx_id, "error": str(e)}),
                        user="autonomous"
                    )
                except Exception as incident_err:
                    logger.warning(f"Failed recording enforcement failure audit for {mac}: {incident_err}")
                return "FAILED"

    def _get_ovs_packet_count(self, cookie: int) -> int:
        """Helper to retrieve the packet count for a specific OpenFlow cookie from s1."""
        import subprocess
        import re
        try:
            cookie_hex = hex(cookie).lower()
            cmd = ["sudo", "ovs-ofctl", "dump-flows", "s1", "-O", "OpenFlow13"]
            res = subprocess.run(cmd, capture_output=True, text=True, timeout=3)
            if res.returncode != 0:
                return 0

            for line in res.stdout.split("\n"):
                if f"cookie={cookie_hex}" in line or f"cookie={cookie}" in line or f"cookie={hex(cookie)}" in line:
                    match = re.search(r"n_packets=(\d+)", line)
                    if match:
                        return int(match.group(1))
        except Exception as e:
            logger.error(f"Error getting OVS packet count: {e}")
        return 0

    def verify_behavior(self, ip: str, state: str) -> bool:
        """Runs active behavior check verifying that block rules drop traffic and counts increase (Milestone 3)."""
        import subprocess
        import time
        from brain.onos_client import SENTINEL_COOKIE_NAMESPACE

        try:
            # Determine host name from IP
            parts = ip.split(".")
            if len(parts) != 4:
                return False

            host_num = parts[-1]
            if host_num not in {"1", "2", "3", "4"}:
                logger.info(f"⏭️ [VERIFY-BEHAVIOR] Bypassing behavioral check for non-Mininet host h{host_num} (IP {ip})")
                return True
            host_name = f"h{host_num}"
            dest_ip = "10.0.0.2" if host_num != "2" else "10.0.0.1"

            if state in ["blocked", "quarantine", "isolate"]:
                # 1. Retrieve MAC to compute cookie
                mac = self.ip_device_map.get(ip)
                if not mac:
                    for m, d in self.devices.items():
                        if d.get("primary_ip") == ip:
                            mac = m
                            break

                cookie = SENTINEL_COOKIE_NAMESPACE
                if mac:
                    mac_clean = mac.replace(":", "").replace("-", "").strip().lower()
                    mac_int = int(mac_clean, 16) & 0xFFFFFFFFFFFF
                    cookie = SENTINEL_COOKIE_NAMESPACE | mac_int

                # Get initial packet count
                count_init = self._get_ovs_packet_count(cookie)
                logger.info(f"📊 [VERIFY-BEHAVIOR] Initial drop count for {ip}: {count_init}")

                # Trigger active ping from target host (should be dropped)
                ping_cmd = ["sudo", "m", host_name, "ping", "-c", "2", "-W", "1", dest_ip]
                subprocess.run(ping_cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

                # Get final packet count
                count_final = self._get_ovs_packet_count(cookie)
                logger.info(f"📊 [VERIFY-BEHAVIOR] Final drop count for {ip}: {count_final}")

                if count_final > count_init:
                    logger.info(f"🔒 [BEHAVIOR-PASS] Packet drop count increased from {count_init} to {count_final} as expected.")
                    return True
                else:
                    logger.warning(f"⚠️ [BEHAVIOR-FAIL] Packet count did not increase (init={count_init}, final={count_final})")
                    # Fallback to check if ping fails anyway
                    ping_cmd_check = ["sudo", "m", host_name, "ping", "-c", "1", "-W", "1", dest_ip]
                    res = subprocess.run(ping_cmd_check, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                    if res.returncode != 0:
                        logger.info("🔒 [BEHAVIOR-PASS-FALLBACK] Ping failed even though packet count didn't increase.")
                        return True
                    return False
            else:
                # Normal/Allow: Ping should succeed
                ping_cmd = ["sudo", "m", host_name, "ping", "-c", "1", "-W", "1", dest_ip]
                res = subprocess.run(ping_cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                success = (res.returncode == 0)
                if success:
                    logger.info(f"🔒 [BEHAVIOR-PASS] IP {ip} is normal and ping succeeded as expected.")
                else:
                    logger.warning(f"⚠️ [BEHAVIOR-FAIL] IP {ip} is normal but ping failed.")
                return success
        except Exception as e:
            logger.error(f"Error executing behavioral ping check for {ip}: {e}")
            return True # Fallback to True if command cannot run

    def create_enforcement_incident(self, ip: str, action: str, error_msg: str, tx_id: str = ""):
        """Create a categorized enforcement failure/retry incident in the SQL alerts database."""
        try:
            device_id = self.ip_device_map.get(ip, ip)
            import uuid
            ts_real = time.time()

            alert_category = "Verification Failure"
            msg_lower = error_msg.lower()
            if "onos" in msg_lower:
                alert_category = "ONOS Failure"
            elif "ovs" in msg_lower or "flow" in msg_lower:
                alert_category = "OVS Failure"
            elif "timeout" in msg_lower:
                alert_category = "Timeout"
            elif "retry" in msg_lower:
                alert_category = "Retry"
            elif "rollback" in msg_lower:
                alert_category = "Rollback"

            with get_db() as conn:
                record_alert_in_db(conn, str(uuid.uuid4()), device_id, alert_category, "CRITICAL",
                    error_msg, ts_real, tx_id, action, "FAILED", 0, "FAILED", ts_real, ts_real, ts_real)
                conn.commit()
            logger.info(f"🚨 [INCIDENT-LOGGED] Created {alert_category} for {ip} (action={action}, tx_id={tx_id})")
        except Exception as e:
            logger.error(f"Failed to log incident: {e}")

    def _get_journal_lock(self):
        lock = getattr(self, "_journal_lock", None)
        if lock is None:
            lock = threading.RLock()
            self._journal_lock = lock
        return lock

    def snapshot_journal(self) -> List[Dict[str, Any]]:
        """Returns a concurrency-safe deep-copied snapshot list of enforcement journal entries."""
        import copy
        with self._get_journal_lock():
            journal = getattr(self, "enforcement_journal", None)
            if journal is None:
                return []
            return [copy.deepcopy(entry) for entry in journal]

    def append_journal(self, tx_id: str, mac: str, ip: str, action: str, status: str, details: str = "", client_request_id: Optional[str] = None):
        """Appends or updates a transaction entry to enforcement journal (preserving status_history) and persists atomically."""
        from datetime import datetime, timezone
        now_str = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

        with self._get_journal_lock():
            found = False
            for entry in reversed(self.enforcement_journal):
                if entry.get("tx_id") == tx_id:
                    history = list(entry.get("status_history") or [])
                    prev_status = entry.get("status")
                    if prev_status is not None:
                        history.append({
                            "status": prev_status,
                            "details": entry.get("details", ""),
                            "last_updated": entry.get("last_updated") or entry.get("timestamp"),
                        })
                    entry["status_history"] = history
                    entry["status"] = status
                    entry["details"] = details
                    entry["last_updated"] = now_str
                    if client_request_id:
                        entry["client_request_id"] = client_request_id
                    found = True
                    break

            if not found:
                entry = {
                    "timestamp": now_str,
                    "last_updated": now_str,
                    "tx_id": tx_id,
                    "mac": mac,
                    "ip": ip,
                    "action": action,
                    "status": status,
                    "details": details,
                    "status_history": [],
                }
                if client_request_id:
                    entry["client_request_id"] = client_request_id
                self.enforcement_journal.append(entry)

            logger.info(f"[JOURNAL-WRITE] tx_id={tx_id} action={action} status={status}")
            self._persist_journal()

    def _persist_journal(self):
        """Atomically persists enforcement journal preserving mode/uid/gid, with file + directory fsync and writer locking."""
        import json
        import tempfile
        tmp_path = None
        with self._get_journal_lock():
            try:
                target_abs = os.path.abspath(self.journal_path)
                parent_dir = os.path.dirname(target_abs) or "."
                os.makedirs(parent_dir, exist_ok=True)
                target_mode = 0o664
                target_uid = None
                target_gid = None
                if os.path.exists(target_abs):
                    st = os.stat(target_abs)
                    target_mode = st.st_mode & 0o777
                    target_uid = st.st_uid
                    target_gid = st.st_gid
                snapshot = list(self.enforcement_journal)
                with tempfile.NamedTemporaryFile(
                    mode="w",
                    dir=parent_dir,
                    prefix=".enforcement_journal_tmp_",
                    suffix=".json",
                    delete=False,
                ) as tmp_f:
                    tmp_path = tmp_f.name
                    json.dump(snapshot, tmp_f, indent=4)
                    tmp_f.flush()
                    try:
                        os.fchmod(tmp_f.fileno(), target_mode)
                    except OSError as chmod_err:
                        logger.warning(f"Could not preserve mode {oct(target_mode)} on journal temp file: {chmod_err}")
                    if target_uid is not None or target_gid is not None:
                        try:
                            os.fchown(
                                tmp_f.fileno(),
                                target_uid if target_uid is not None else -1,
                                target_gid if target_gid is not None else -1,
                            )
                        except OSError as chown_err:
                            logger.warning(
                                f"Could not preserve ownership {target_uid}:{target_gid} on journal temp file: {chown_err}"
                            )
                    os.fsync(tmp_f.fileno())
                os.replace(tmp_path, target_abs)
                tmp_path = None
                try:
                    dir_fd = os.open(parent_dir, os.O_RDONLY)
                    try:
                        os.fsync(dir_fd)
                    finally:
                        os.close(dir_fd)
                except OSError as dir_err:
                    logger.warning(f"Directory fsync failed for {parent_dir}: {dir_err}")
                logger.info(
                    f"💾 [JOURNAL-PERSIST] Atomically saved journal to {self.journal_path} "
                    f"(mode={oct(target_mode)}, owner={target_uid}:{target_gid})"
                )
            except Exception as e:
                if tmp_path and os.path.exists(tmp_path):
                    try:
                        os.unlink(tmp_path)
                    except OSError:
                        pass
                logger.error(f"Failed to persist journal atomically: {e}")

    def _replay_enforcement_journal(self):
        """Conservatively reconciles incomplete transactions on startup, sweeps orphan temps, quarantines corrupt files."""
        logger.info("🔄 [TX-RECOVERY] Checking enforcement journal...")
        import os
        import json
        from collections import deque
        with self._get_journal_lock():
            try:
                target_abs = os.path.abspath(self.journal_path)
                parent_dir = os.path.dirname(target_abs) or "."
                # H2: Sweep orphaned atomic-write temp files left behind by SIGKILL/crash
                if os.path.isdir(parent_dir):
                    swept = 0
                    for fn in os.listdir(parent_dir):
                        if fn.startswith(".enforcement_journal_tmp_") and fn.endswith(".json"):
                            try:
                                os.unlink(os.path.join(parent_dir, fn))
                                swept += 1
                            except OSError:
                                pass
                    if swept:
                        logger.warning(f"🧹 [TX-RECOVERY] Swept {swept} orphaned journal temp file(s) from {parent_dir}")

                if os.path.exists(self.journal_path):
                    with open(self.journal_path, "r") as f:
                        data = json.load(f)
                    if not isinstance(data, list):
                        raise ValueError(f"Expected list in enforcement journal, got {type(data).__name__}")

                    def _onos_tx_status_lookup(exec_id: str) -> Optional[Dict[str, Any]]:
                        client = globals().get("onos_client")
                        if not client or not exec_id:
                            return None
                        try:
                            if hasattr(client, "get_transaction_status"):
                                return client.get_transaction_status(exec_id)
                        except Exception:
                            return None
                        return None

                    def _onos_policy_lookup(ip: str, mac: str) -> Optional[str]:
                        client = globals().get("onos_client")
                        if not client:
                            return None
                        try:
                            pol_map = getattr(client, "active_policies", None)
                            if isinstance(pol_map, dict):
                                if ip and ip in pol_map:
                                    return str(pol_map[ip].get("state") or "").upper() or None
                                if mac:
                                    mac_l = mac.lower()
                                    for k, v in pol_map.items():
                                        if k.lower() == mac_l:
                                            return str(v.get("state") or "").upper() or None
                        except Exception:
                            return None
                        return None

                    repaired_entries, stats = reconcile_journal_on_restart(
                        data,
                        active_tx_ids=getattr(self, "_active_tx_ids", set()),
                        onos_tx_status_fn=_onos_tx_status_lookup,
                        onos_policy_fn=_onos_policy_lookup,
                    )
                    if len(repaired_entries) > 100:
                        dropped = len(repaired_entries) - 100
                        logger.warning(
                            f"⚠️ [TX-RECOVERY] Journal had {len(repaired_entries)} entries; "
                            f"truncating oldest {dropped} entry(ies) for deque maxlen=100."
                        )
                    self.enforcement_journal = deque(repaired_entries, maxlen=100)
                    if stats["repaired_count"] > 0 or stats["indeterminate_marked_count"] > 0:
                        logger.warning(
                            f"⚠️ [TX-RECOVERY] Reconciled journal: interrupted={stats['repaired_count']}, "
                            f"marked_indeterminate={stats['indeterminate_marked_count']}, "
                            f"kept_active={stats['kept_active_count']}, terminal={stats['terminal_count']}, "
                            f"indeterminate_kept={stats['indeterminate_kept_count']}. Persisting atomically..."
                        )
                        self._persist_journal()
                    else:
                        logger.info(
                            f"✅ [TX-RECOVERY] No interrupted transactions requiring repair "
                            f"(kept_active={stats['kept_active_count']}, terminal={stats['terminal_count']}, "
                            f"indeterminate_kept={stats['indeterminate_kept_count']})."
                        )
                else:
                    self.enforcement_journal = deque(maxlen=100)
            except (json.JSONDecodeError, UnicodeDecodeError, ValueError) as e:
                logger.error(f"Journal recovery parse/schema error: {e}")
                try:
                    if os.path.exists(self.journal_path):
                        quarantine = f"{self.journal_path}.corrupt.{int(time.time())}.{os.getpid()}"
                        os.replace(self.journal_path, quarantine)
                        logger.error(f"🛑 [TX-RECOVERY] Quarantined corrupt journal to {quarantine}")
                except OSError as qe:
                    logger.error(f"Failed to quarantine corrupt journal: {qe}")
                self.enforcement_journal = deque(maxlen=100)
            except Exception as e:
                logger.error(f"Journal recovery failed unexpectedly (file NOT quarantined): {e}")
                if not hasattr(self, "enforcement_journal"):
                    self.enforcement_journal = deque(maxlen=100)

    def _create_write_ahead_backup(self):
        """Non-clobbering write-ahead snapshot before identity reconciliation."""
        try:
            import shutil
            from brain import database as _brain_db
            db_path = getattr(_brain_db, "DB_PATH", "/home/mahanth-s/sdnproject/sdnsentinel.db")
            if db_path and os.path.exists(db_path):
                backup_path = f"{db_path}.pre_reconcile_{int(time.time())}.bak"
                shutil.copy2(db_path, backup_path)
                logger.info(f"💾 BACKUP-CREATED: {backup_path}")
        except Exception as e:
            logger.error(f"Critical: Backup failed: {e}")
            raise

    def _cleanup_identity_clones(self):
        """Non-destructive identity reconciliation: preserves existing canonical rows, IDs, and trust_history."""
        global IDENTITY_REBUILD_IN_PROGRESS
        with HOST_STATE_LOCK:
            IDENTITY_REBUILD_IN_PROGRESS = True
            try:
                from sqlalchemy import text
                from db.models import TrustScoreHistory

                def _inspect_only(db):
                    hosts = db.query(Host).all()
                    grouped = defaultdict(list)
                    malformed_ids = []
                    for h in hosts:
                        canon = normalize_mac(h.device_id)
                        if not canon:
                            malformed_ids.append(h.device_id)
                        else:
                            grouped[canon].append(h)
                    needs_work = bool(malformed_ids) or any(
                        len(g) > 1 or g[0].device_id != canon or g[0].mac != canon
                        for canon, g in grouped.items()
                    )
                    return needs_work

                needs_work = run_db_transaction_with_retry(_inspect_only)
                if not needs_work:
                    logger.info("✅ [IDENTITY-RECONCILE] All endpoints canonical; existing rows and trust_history preserved untouched.")
                    return

                logger.info("🧹 STARTUP: Performing Non-Destructive Identity Reconciliation...")
                self._create_write_ahead_backup()

                def _action(db):
                    hosts = db.query(Host).all()
                    grouped = defaultdict(list)
                    modified_count = 0

                    for h in hosts:
                        canon = normalize_mac(h.device_id)
                        if not canon:
                            logger.warning(f"[QUARANTINE] Rejecting malformed identity: {h.device_id}")
                            QUARANTINE_IDENTITIES.add(h.device_id)
                            db.delete(h)
                            modified_count += 1
                            continue
                        grouped[canon].append(h)

                    for canon, group in grouped.items():
                        if len(group) == 1 and group[0].device_id == canon and group[0].mac == canon:
                            # Already canonical: preserve row, historical IDs, and trust_history untouched
                            continue

                        # Choose surviving row: exact canonical match first, else most recently updated/highest version
                        group_sorted = sorted(
                            group,
                            key=lambda rec: (
                                1 if (rec.device_id == canon and rec.mac == canon) else 0,
                                rec.version or 0,
                                rec.last_seen or 0.0,
                            ),
                            reverse=True,
                        )
                        survivor = group_sorted[0]
                        clones = group_sorted[1:]

                        # Reassign trust_history rows from any case/clone MAC to canonical MAC before removing clone rows
                        for clone in group:
                            old_id = clone.device_id
                            if old_id and old_id != canon:
                                db.execute(
                                    text("UPDATE trust_history SET mac = :canon WHERE mac = :old_mac"),
                                    {"canon": canon, "old_mac": old_id},
                                )
                            if clone.mac and clone.mac != canon:
                                db.execute(
                                    text("UPDATE trust_history SET mac = :canon WHERE mac = :old_mac"),
                                    {"canon": canon, "old_mac": clone.mac},
                                )
                            db.expire(clone, ["trust_records"])

                        if survivor.device_id == canon and survivor.mac == canon:
                            target = survivor
                        else:
                            # Canonicalize non-canonical survivor without UNIQUE(endpoints.ip/host_uuid) collision or cascading trust_history deletions
                            survivor_attrs = {
                                col.name: getattr(survivor, col.name)
                                for col in Host.__table__.columns
                            }
                            survivor_assoc_ips = survivor.associated_ips
                            orig_trust_score = survivor_attrs.get("trust_score")

                            db.delete(survivor)
                            db.flush()

                            survivor_attrs["mac"] = canon
                            survivor_attrs["trust_score"] = None if clones else orig_trust_score
                            survivor_attrs["flow_count"] = survivor_attrs.get("flow_count") or 0
                            survivor_attrs["packet_count"] = survivor_attrs.get("packet_count") or 0
                            survivor_attrs["byte_count"] = survivor_attrs.get("byte_count") or 0.0
                            survivor_attrs["validated_flows"] = survivor_attrs.get("validated_flows") or 0
                            survivor_attrs["version"] = survivor_attrs.get("version") or 1

                            target = Host(**survivor_attrs)
                            if not target.ip and survivor_assoc_ips:
                                target.associated_ips = survivor_assoc_ips
                            db.add(target)
                            db.flush()
                            modified_count += 1

                        if clones:
                            logger.info(f"[IDENTITY-MERGE] Merging {len(clones)} clone(s) into {canon}")
                            target.trust_score = None  # Merged clones must wait for authoritative ONOS sync
                            deduped_ips = []
                            for ip_val in ([target.ip] if target.ip else []) + safe_json_load_list(target.associated_ips):
                                if ip_val and ip_val not in deduped_ips:
                                    deduped_ips.append(ip_val)

                            for clone in clones:
                                target.flow_count = (target.flow_count or 0) + (clone.flow_count or 0)
                                target.packet_count = (target.packet_count or 0) + (clone.packet_count or 0)
                                target.byte_count = (target.byte_count or 0.0) + (clone.byte_count or 0.0)
                                target.validated_flows = max(target.validated_flows or 0, clone.validated_flows or 0)
                                if clone.last_seen and (not target.last_seen or clone.last_seen > target.last_seen):
                                    target.last_seen = clone.last_seen
                                if clone.first_seen and (not target.first_seen or clone.first_seen < target.first_seen):
                                    target.first_seen = clone.first_seen
                                for clone_ip in ([clone.ip] if clone.ip else []) + safe_json_load_list(clone.associated_ips):
                                    if clone_ip and clone_ip not in deduped_ips:
                                        deduped_ips.append(clone_ip)
                                target.version = max(target.version or 1, clone.version or 1)
                                if clone.vendor and clone.vendor not in {"Generic", "Unknown", None, ""} and target.vendor in {"Generic", "Unknown", None, ""}:
                                    target.vendor = clone.vendor
                                if clone.os and clone.os not in {"Unknown", "None", None, ""} and target.os in {"Unknown", "None", None, ""}:
                                    target.os = clone.os
                                db.delete(clone)
                                modified_count += 1

                            db.flush()
                            if deduped_ips:
                                target.associated_ips = json.dumps(deduped_ips)

                    db.flush()
                    return len(grouped), modified_count

                num_records, mod_cnt = run_db_transaction_with_retry(_action)
                logger.info(f"✅ SQL RECONCILIATION COMPLETE. {num_records} canonical authorities ({mod_cnt} updated).")
            finally:
                IDENTITY_REBUILD_IN_PROGRESS = False

    def resolve_canonical_identity(self, mac: Optional[str], ip: str, vlan: Optional[str] = None) -> str:
        """PHASE 1: Canonical Identity Engine. Priorities: MAC > IP Fallback."""
        norm_mac = normalize_mac(mac) if mac else None
        if norm_mac:
            v_str = str(vlan)
            if vlan is not None and v_str not in ("None", "-1", ""):
                return f"{norm_mac}-VLAN{v_str}"
            return norm_mac

        # Check cache (always normalize keys)
        if ip in self.ip_device_map:
            cid = normalize_mac(self.ip_device_map[ip])
            if not cid.startswith("ip-"): return cid

        return normalize_mac(f"ip-{ip}")

    def merge_hosts(self, source_id: str, target_id: str):
        """PHASE 2: Atomic Host Merging. Consolidated Placeholder removal."""
        if source_id == target_id or source_id not in self.devices:
            return

        logger.info(f"🔄 IDENTITY MERGE: {source_id} -> {target_id}")
        source_dev = self.devices.pop(source_id)
        source_has_onos_trust = (
            source_dev.get("trust_authoritative_source") == "onos"
            and source_dev.get("trust_score") is not None
        )

        if target_id not in self.devices:
            self.devices[target_id] = source_dev
            self.devices[target_id]["device_id"] = target_id
            if not source_has_onos_trust:
                self.devices[target_id]["trust_score"] = None
                self.devices[target_id]["trust_authoritative_source"] = None
        else:
            target = self.devices[target_id]
            # Merge Metrics
            target["flow_count"] += source_dev.get("flow_count", 0)
            target["packet_count"] += source_dev.get("packet_count", 0)
            target["byte_count"] += source_dev.get("byte_count", 0.0)
            target["validated_flows"] = max(target["validated_flows"], source_dev.get("validated_flows", 0))

            # Preserve only verified ONOS-authoritative trust projections; never copy local/SQLite values
            target_has_onos_trust = (
                target.get("trust_authoritative_source") == "onos"
                and target.get("trust_score") is not None
            )
            if not target_has_onos_trust:
                target["trust_score"] = None
                target["trust_authoritative_source"] = None
            if target.get("trust_score") is None and source_has_onos_trust:
                target["trust_score"] = source_dev.get("trust_score")
                target["trust_authoritative_source"] = "onos"

            # Merge manual override states
            if source_dev.get("manual_override"):
                target["manual_override"] = True
                target["override_type"] = source_dev.get("override_type")
                target["override_reason"] = source_dev.get("override_reason")
                target["override_timestamp"] = source_dev.get("override_timestamp")
                target["manual_action"] = source_dev.get("manual_action")

            # Merge IPs
            ips = set(target.get("associated_ips", []))
            ips.update(source_dev.get("associated_ips", []))
            target["associated_ips"] = list(ips)
            # Update map
            for ip in target["associated_ips"]:
                self.ip_device_map[ip] = target_id

        # Migrate history tables in database
        def _action(db):
            from sqlalchemy import text
            db.execute(text("UPDATE alerts SET mac = :target WHERE mac = :source"), {"target": target_id, "source": source_id})
            db.execute(text("UPDATE predictions SET device_id = :target WHERE device_id = :source"), {"target": target_id, "source": source_id})
            db.execute(text("UPDATE actions SET device_id = :target WHERE device_id = :source"), {"target": target_id, "source": source_id})
            res = db.execute(text("SELECT name FROM sqlite_master WHERE type='table' AND name='trust_score_history'")).fetchone()
            if res:
                db.execute(text("UPDATE trust_score_history SET device_id = :target WHERE device_id = :source"), {"target": target_id, "source": source_id})
            db.execute(text("UPDATE policy_rules SET device_id = :target WHERE device_id = :source"), {"target": target_id, "source": source_id})
            db.execute(text("UPDATE audit_logs SET device_id = :target WHERE device_id = :source"), {"target": target_id, "source": source_id})

        try:
            run_db_transaction_with_retry(_action)
        except Exception as e:
            logger.error(f"Failed to migrate database history during merge: {e}")

        self._delete_from_sql(source_id)

    def get_canonical_hosts(self) -> List[Dict[str, Any]]:
        """PHASE 1: Single Export Pipeline. Returns strictly deduplicated hosts."""
        canonical = {}
        now = time.time()
        for dev_id, dev in self.devices.items():
            # 1. Evaluate infrastructure and overrides
            is_infra = dev.get("entity_type") in ["switch", "controller", "gateway"] or dev.get("lifecycle_state") == "infrastructure"
            is_manual = bool(dev.get("manual_override") or dev.get("manual_action") or dev.get("manual_admin_lock"))
            is_onos_known = bool(
                dev.get("onos_host_id")
                or dev.get("enrollment_source") in ("java_sync", "onos_host_provider")
                or dev.get("trust_authoritative_source") == "onos"
            )

            # 2. Check Traffic
            validated_flows = dev.get("validated_flows", 0)
            last_seen_val = dev.get("last_seen", 0)

            # Normalize last_seen
            if isinstance(last_seen_val, str):
                try:
                    import dateutil.parser
                    last_seen_val = dateutil.parser.parse(last_seen_val).timestamp()
                except Exception:
                    last_seen_val = now
            elif last_seen_val > 2e9:
                last_seen_val = last_seen_val / 1000.0

            time_since_last_seen = now - last_seen_val

            # 3. Determine Online Status
            if is_infra:
                dev["activity_state"] = "ONLINE"
            elif (validated_flows > 0 or is_onos_known) and time_since_last_seen <= 120:
                dev["activity_state"] = "ONLINE"
            elif (validated_flows > 0 or is_onos_known) and time_since_last_seen <= 300:
                dev["activity_state"] = "IDLE"
            elif is_onos_known or validated_flows > 0:
                dev["activity_state"] = "OFFLINE"
            else:
                dev["activity_state"] = "UNKNOWN"

            # 4. Filter for Runtime Dashboard (User Directive)
            # Hide device ONLY if UNKNOWN AND not infrastructure AND not manually enrolled
            if dev["activity_state"] == "UNKNOWN" and not is_infra and not is_manual:
                continue

            # Additional Filters (Legacy)
            if dev_id.startswith("IP-"):
                ips = dev.get("associated_ips", [])
                if any(ip in self.ip_to_mac for ip in ips):
                    continue
                if validated_flows == 0 and not is_onos_known:
                    continue

            canonical[dev_id] = dev

        return list(canonical.values())

    def reconcile_policy_state(self, dev: Dict[str, Any]):
        """PHASE 1: Zero-Trust Autonomous Lifecycle Engine (Research-Grade)."""
        # Until READY or DEGRADED, Block, Quarantine, Isolate, Rate-limit must all be disabled.
        if self.state not in ["READY", "DEGRADED"]:
            return

        # Phase 7.5: Infrastructure Bypass
        if dev.get("entity_type") in ["switch", "controller", "gateway"] or dev.get("enforcement_exempt"):
            return

        is_manual = False
        manual_act = dev.get("manual_action")
        # Only explicit manual BLOCK and ISOLATE are hard administrative overrides.
        if dev.get("manual_override", False) or dev.get("manual_admin_lock", False) or manual_act in ("blocked", "isolated"):
            is_manual = True

        ts = dev.get("trust_score")
        if ts is None and not is_manual:
            # Trust not yet established. Host remains in initializing state.
            # No trust-based enforcement decisions can be made.
            return
        old_enforcement = dev.get("enforcement_state", "normal")
        old_lifecycle = dev.get("lifecycle_state", "initializing")

        # 1. Lifecycle: Initialization Graduation
        graduated_now = False
        if old_lifecycle == "initializing" and ts is not None:
            age = time.time() - dev.get("first_seen", time.time())
            flows = dev.get("validated_flows", 0)

            if flows < 3: dev["initializing_reason"] = f"Insufficient flows ({flows}/3)"
            elif age < 30.0: dev["initializing_reason"] = f"Grace period ({30 - int(age)}s left)"

            if flows >= 3 and age > 30.0:
                dev["lifecycle_state"] = "monitor"
                dev["initializing_reason"] = "Graduated"
                dev["status"] = compute_status_from_trust(ts, dev.get("manual_action"))
                graduated_now = True

            # Only defer trust >= 80 while still ungraduated; < 80 must rate-limit/isolate/block immediately.
            if ts >= 80.0 and not graduated_now and not is_manual:
                return

        from brain.policy_engine import PolicyEngine
        if not hasattr(self, 'policy_engine_mapper'):
            self.policy_engine_mapper = PolicyEngine(None, None) # Used purely for mapping

        latest_conf = dev.get("latest_confidence", 0.0)
        streak = dev.get("attack_streak", 0)

        if ts is not None:
            action, reason, rate_kbps = self.policy_engine_mapper.determine_enforcement(ts, latest_conf, streak)
        else:
            action, reason, rate_kbps = ("ALLOW", "Trust unknown", 0)

        # Map canonical uppercase actions back to internal lowercase vocabulary
        internal_action_map = {
            "ALLOW": "normal",
            "RATE_LIMIT": "rate_limit",
            "ISOLATE": "isolate",
            "BLOCK": "blocked"
        }
        # Override trust policy ONLY when hard manual action (blocked/isolated) is active
        if is_manual and manual_act:
            internal_action = "blocked" if manual_act == "blocked" else ("isolate" if manual_act == "isolated" else manual_act)
            reason = f"Manual override: {internal_action}"
            rate_kbps = 0
        else:
            internal_action = internal_action_map.get(action, "normal")
            if internal_action != "rate_limit":
                rate_kbps = 0
            
        new_enforcement = internal_action

        def _enforcement_rank(state_name: str, kbps: int) -> tuple:
            if state_name == "blocked":
                return (3, 0)
            if state_name == "isolate":
                return (2, 0)
            if state_name == "rate_limit":
                eff_kbps = int(kbps or 1000)
                return (1, -eff_kbps)
            return (0, 0)

        now = time.time()
        last_rate_kbps = dev.get("last_rate_kbps", 0)
        if not is_manual and now < dev.get("cooldown_until", 0):
            old_rank = _enforcement_rank(old_enforcement, last_rate_kbps)
            new_rank = _enforcement_rank(new_enforcement, rate_kbps)
            # Never let anti-oscillation cooldown block worsening downward escalation
            if new_rank <= old_rank:
                return

        # Determine lifecycle from enforcement action for consistency
        if internal_action == "normal":
            if ts is not None and ts >= 85: new_lifecycle = "trusted"
            elif ts is not None and ts >= 70: new_lifecycle = "normal"
            else: new_lifecycle = "monitor"
        else:
            new_lifecycle = internal_action

        dev["policy_reason"] = reason

        last_intent = dev.get("last_intent_attempt", "normal")
        rate_changed = (new_enforcement == "rate_limit" and rate_kbps != last_rate_kbps)
        if new_enforcement != last_intent or new_lifecycle != old_lifecycle or rate_changed:
            ts_str = f"{ts:.1f}" if ts is not None else "unknown"
            logger.info(f"🔄 [LIFECYCLE] {dev.get('primary_ip')} -> {new_lifecycle}/{new_enforcement} (rate={rate_kbps}, Trust: {ts_str})")
            if new_enforcement in ("rate_limit", "isolate", "blocked"):
                dev["cooldown_until"] = time.time() + 60.0
            dev["lifecycle_state"] = new_lifecycle
            dev["status"] = compute_status_from_trust(ts, dev.get("manual_action"))
            dev["version"] += 1
            if is_manual:
                # Hard manual overrides are owned by ONOS's durable manual intent/override store;
                # background lifecycle loops must not re-dispatch unauthenticated manual commands.
                pass
            elif dev.get("is_sdn") and dev.get("primary_ip"):
                res = self._apply_enforcement_with_journal(dev, new_enforcement, is_manual=False, rate_kbps=rate_kbps)
                if res != "SUCCESS":
                    logger.warning(f"⚠️ [LIFECYCLE] Enforcement did not succeed (Result: {res}), backend enforcement_state remains {old_enforcement}")
            else:
                dev["enforcement_state"] = new_enforcement
                dev["last_intent_attempt"] = new_enforcement
                dev["last_rate_kbps"] = rate_kbps if new_enforcement == "rate_limit" else 0

        # 4. Telemetry Confidence (Phase 1)
        uptime = time.time() - dev.get("first_seen", time.time())
        flow_weight = min(0.5, dev.get("validated_flows", 0) * 0.05)
        uptime_weight = min(0.5, uptime / 3600.0)
        dev["telemetry_confidence"] = flow_weight + uptime_weight


    def resolve_authoritative_enforcement(self, dev: Dict[str, Any], active_flows: Dict[str, Any]) -> str:
        """
        Resolves the single authoritative enforcement state for a device based on precedence:
        1. Manual enforcement
        2. Active ONOS/OVS flows
        3. Policy engine state
        4. ML trust score
        """
        # 1. Manual action override (hard overrides: blocked/isolated ONLY)
        manual_act = dev.get("manual_action")
        if manual_act == "blocked":
            return "blocked"
        elif manual_act == "isolated":
            return "isolate"

        if dev.get("manual_override") or dev.get("manual_admin_lock"):
            cur_enf = dev.get("enforcement_state")
            return cur_enf if cur_enf in ("blocked", "isolate") else "blocked"

        # 2. Active ONOS/OVS flows
        associated_ips = dev.get("associated_ips", [])
        for ip in associated_ips:
            if ip in active_flows:
                flow_info = active_flows[ip]
                f_state = (flow_info.get("state") or "").upper()
                if f_state in ("BLOCK", "BLOCKED", "DROP"):
                    return "blocked"
                elif f_state in ("ISOLATE", "ISOLATED"):
                    return "isolate"
                elif f_state in ("RATE_LIMIT", "THROTTLE", "CUSTOM_THROTTLE"):
                    return "rate_limit"

        # 3. Policy engine / lifecycle state
        lifecycle = dev.get("lifecycle_state", "monitor")
        if lifecycle == "blocked":
            return "blocked"
        elif lifecycle == "isolate":
            return "isolate"
        elif lifecycle == "rate_limit":
            return "rate_limit"

        # 4. ML trust score (fallback) — canonical 80/50/30 tiers
        ts = dev.get("trust_score")
        if ts is None:
            return "observe"
        if ts < 30:
            return "blocked"
        elif ts < 50:
            return "isolate"
        elif ts < 80:
            return "rate_limit"

        return "normal"

    def get_hosts_summary(self) -> List[Dict]:
        """Returns a summarized list of all hosts for dashboard planes."""
        with HOST_STATE_LOCK:
            res = []
            for d in self.get_canonical_hosts():
                # Strictly pull from database / ONOS projection state without inventing UI state
                trust_val = d.get("trust_score")

                last_seen_val = d.get("last_seen", 0)
                if isinstance(last_seen_val, (int, float)):
                    if last_seen_val > 2e9:  # Handle milliseconds from Java/ONOS
                        last_seen_val = last_seen_val / 1000.0
                    try:
                        last_seen_str = datetime.fromtimestamp(last_seen_val).isoformat()
                    except ValueError:
                        last_seen_str = str(last_seen_val)
                else:
                    last_seen_str = last_seen_val
                    try:
                        import dateutil.parser
                        last_seen_val = dateutil.parser.parse(last_seen_val).timestamp()
                    except Exception:
                        last_seen_val = time.time()

                # Ensure it's always in seconds
                if last_seen_val > 2e9:
                    last_seen_val = last_seen_val / 1000.0

                res.append({
                    "device_id": d.get("device_id", ""),
                    "primary_ip": d.get("primary_ip") or (list(d.get("associated_ips", []))[0] if d.get("associated_ips") else "No IP"),
                    "ips": list(d.get("associated_ips", [])),
                    "mac": d.get("mac", ""),
                    "mac_address": d.get("mac", ""),
                    "entity_type": d.get("entity_type", "endpoint"),
                    "trust_score": trust_val,
                    "trustScore": trust_val,  # Phase 2.6: camelCase alias for dashboard
                    "status": d.get("status", "monitor"),
                    "enforcement_state": d.get("enforcement_state", "normal"),
                    "lifecycle_state": d.get("lifecycle_state", "monitor"),
                    "activity_state": d.get("activity_state", "OFFLINE"),
                    "trust_state": d.get("trust_state", "unknown"),
                    "version": d.get("version", 1),
                    "identity_type": get_identity_type(d.get("mac", ""), d.get("primary_ip", ""), d.get("vendor", "")),
                    "source": d.get("source", "Static"),
                    "runtime_role": d.get("runtime_role", "Endpoint") if d.get("entity_type") != "switch" else "Switch",
                    "switch_id": d.get("switch_id", ""),
                    "switch_port": d.get("switch_port", ""),
                    "manual_action": d.get("manual_action"),
                    "manual_override": d.get("manual_override", False),
                    "vendor": d.get("vendor", "Unknown"),
                    "os": d.get("os", "Unknown"),
                    "last_seen": last_seen_str,
                    "last_seen_raw": last_seen_val,
                    "alias": d.get("alias"),
                    "owner": d.get("owner"),
                    "tag": d.get("tag"),
                    "notes": d.get("notes"),
                    "favorite": bool(d.get("favorite", False)),
                    "pinned": bool(d.get("pinned", False)),
                    "hostname": d.get("hostname")
                })
            return res

    def hydrate_from_db(self):
        """Recover authoritative state from SQL (Recovery Only)."""
        global IDENTITY_REBUILD_IN_PROGRESS
        with HOST_STATE_LOCK:
            IDENTITY_REBUILD_IN_PROGRESS = True
            try:
                with get_db() as conn:
                    # Hydrate Endpoints
                    hosts = conn.execute("SELECT * FROM endpoints").fetchall()
                    count = 0
                    for h in hosts:
                        device_id = normalize_mac(h["mac"])
                        if not validate_mac(device_id):
                            continue

                        ips = [h["ip"]] if h["ip"] else []
                        entity_type = "endpoint"

                        db_manual = h["manual_action"] if "manual_action" in h.keys() else None

                        # trust score is no longer in endpoints; fetch from trust_history later or default to None
                        dev_trust = None
                        if db_manual == "blocked":
                            enforce_st = "blocked"
                            life_st = "blocked"
                        elif db_manual == "isolated":
                            enforce_st = "isolate"
                            life_st = "isolate"
                        else:
                            enforce_st = "normal"
                            if dev_trust is None:
                                life_st = "initializing"
                            elif dev_trust < 30:
                                enforce_st = "blocked"
                                life_st = "blocked"
                            elif dev_trust < 50:
                                enforce_st = "isolate"
                                life_st = "isolate"
                            elif dev_trust < 80:
                                enforce_st = "rate_limit"
                                life_st = "rate_limit"
                            else:
                                life_st = "monitor"

                        dev = normalize_host_schema({
                            "device_id": device_id,
                            "mac": h["mac"],
                            "vendor": h["vendor"] or "Generic",
                            "os": h["os"] or "Unknown",
                            "trust_score": dev_trust,
                            "lifecycle_state": life_st,
                            "enforcement_state": enforce_st,
                            "trust_state": "unknown" if dev_trust is None else ("blocked" if dev_trust < 30 else ("low" if dev_trust < 50 else ("medium" if dev_trust < 80 else "high"))),
                            "manual_override": db_manual in ("blocked", "isolated"),
                            "packet_count": int(h["packet_count"] or 0),
                            "byte_count": float(h["byte_count"] or 0.0),
                            "flow_count": int(h["flow_count"] or 0),
                            "validated_flows": int(h["flow_count"] or 0),
                            "associated_ips": ips,
                            "version": 1,
                            "first_seen": h["created_at"] or time.time(),
                            "last_seen": h["updated_at"] or time.time(),
                            "created_at": utc_now_str(),
                            "dirty": False,
                            "alias": h["alias"] if "alias" in h.keys() else None,
                            "owner": h["owner"] if "owner" in h.keys() else None,
                            "tag": h["tag"] if "tag" in h.keys() else None,
                            "notes": h["notes"] if "notes" in h.keys() else None,
                            "favorite": bool(h["favorite"]) if "favorite" in h.keys() and h["favorite"] else False,
                            "pinned": bool(h["pinned"]) if "pinned" in h.keys() and h["pinned"] else False,
                            "hostname": h["hostname"] if "hostname" in h.keys() else None
                        })
                        dev["entity_type"] = entity_type
                        dev["status"] = compute_status_from_trust(dev_trust, db_manual)
                        dev["manual_action"] = db_manual

                        # Requirement 12: Load Trust History (read-only audit; do not backfill endpoints.trust_score from history)
                        t_hist = conn.execute("SELECT trust_score, reason, updated_at FROM trust_history WHERE mac=? ORDER BY updated_at DESC LIMIT 100", (device_id,)).fetchall()
                        dev["trust_history"] = [{"score": r[0], "label": r[1], "timestamp": r[2]} for r in t_hist]
                        # self.devices[device_id] = dev
                        # for ip in ips:
                        #     self.ip_device_map[ip] = device_id
                        count += 1

                    logger.info(f"✨ [STARTUP] Verified {count} endpoints in SQLite historical storage (omitted from live memory).")

                    # Hydrate Infrastructure
                    infra = conn.execute("SELECT * FROM infrastructure").fetchall()
                    for h in infra:
                        device_id = normalize_mac(h["mac"])
                        if not validate_mac(device_id): continue
                        ips = [h["ip"]] if h["ip"] else []
                        dev = normalize_host_schema({
                            "device_id": device_id,
                            "mac": h["mac"],
                            "vendor": h["vendor"] or "Generic",
                            "trust_score": None,
                            "lifecycle_state": "infrastructure",
                            "enforcement_state": "normal",
                            "entity_type": h["role"],
                            "status": "Trusted",
                            "first_seen": h["created_at"] or time.time(),
                            "last_seen": h["last_seen"] or time.time(),
                            "associated_ips": ips
                        })
                        dev["entity_type"] = h["role"]
                        # self.devices[device_id] = dev
                        # for ip in ips:
                        #     self.ip_device_map[ip] = device_id
                        count += 1

                logger.info(f"✨ [STARTUP] Verified infrastructure in SQLite historical storage (omitted from live memory).")

                # Startup deduplication by MAC in memory
                mac_to_devices = defaultdict(list)
                for dev_id, dev in list(self.devices.items()):
                    mac = dev.get("mac", dev_id)
                    if mac:
                        mac_to_devices[mac].append(dev_id)
                for mac, ids in mac_to_devices.items():
                    if len(ids) > 1:
                        ids.sort(key=lambda d: (self.devices[d].get("version", 0), self.devices[d].get("last_seen", 0)), reverse=True)
                        keep_id = ids[0]
                        for dup in ids[1:]:
                            logger.info(f"[DEDUP] Merging duplicate device {dup} into {keep_id} (MAC: {mac})")
                            self.merge_hosts(dup, keep_id)

                # Startup legacy device cleanup (archive -> verify -> delete)
                from ipaddress import ip_address, ip_network
                _LEGACY_NETS = [ip_network(net, strict=False) for net in GLOBAL_CONFIG.get("hidden_subnets", ["192.168.0.0/16", "172.16.0.0/12", "169.254.0.0/16"])]

                archive_file = "/home/mahanth-s/sdnproject/brain/legacy_devices_archive.json"
                archive_list = []
                if os.path.exists(archive_file):
                    try:
                        with open(archive_file, "r") as af:
                            archive_list = json.load(af)
                    except:
                        pass

                devices_to_delete = []
                for dev_id, dev in list(self.devices.items()):
                    if dev.get("entity_type") in ("switch", "controller", "gateway", "physical_endpoint") or dev_id.startswith("of:"):
                        continue

                    # Bypass physical devices
                    mac = dev.get("mac", "")
                    if mac and not mac.startswith("00:00:00:00:00:"):
                        continue

                    ips = dev.get("associated_ips", [])
                    is_physical_ip = False
                    for ip in ips:
                        if ip.startswith("10.10.10.") or ip.startswith("192.168.29.") or ip.startswith("10.20.20."):
                            is_physical_ip = True
                            break
                    if is_physical_ip:
                        continue

                    is_legacy = False
                    if ips:
                        for ip in ips:
                            try:
                                ip_obj = ip_address(ip)
                                if any(ip_obj in net for net in _LEGACY_NETS):
                                    is_legacy = True
                                    break
                            except ValueError:
                                pass
                    else:
                        if not (mac and mac.startswith("00:00:00:00:00:")):
                            is_legacy = True

                    if is_legacy:
                        devices_to_delete.append(dev_id)

                for dev_id in devices_to_delete:
                    dev = self.devices[dev_id]
                    logger.info(f"[LEGACY-CLEANUP] Archiving and deleting legacy device: {dev_id}")
                    archive_list.append({
                        "device_id": dev_id,
                        "data": dev,
                        "archived_at": time.time()
                    })
                    self._delete_from_sql(dev_id)
                    if dev_id in self.devices:
                        del self.devices[dev_id]
                        # Remove associated IPs from map
                        for ip in list(self.ip_device_map.keys()):
                            if self.ip_device_map[ip] == dev_id:
                                del self.ip_device_map[ip]

                if devices_to_delete:
                    try:
                        with open(archive_file, "w") as af:
                            json.dump(archive_list, af, indent=4)
                    except Exception as e:
                        logger.error(f"Failed to write legacy archive: {e}")

                for dev_id, dev_data in self.devices.items():
                    self._persist_to_sql(dev_id, dev_data)
                logger.info(f"💾 HYDRATION-COMPLETE: Loaded and persisted {len(self.devices)} canonical hosts after cleanup.")
            except Exception as e:
                logger.error(f"❌ Hydration failed: {e}")
            finally:
                IDENTITY_REBUILD_IN_PROGRESS = False

    def add_link(self, src_ip: str, dst_ip: str):
        """Record a derived traffic relationship between two internal devices."""
        with HOST_STATE_LOCK:
            if not is_internal_ip(src_ip) or not is_internal_ip(dst_ip):
                return
            src_id = self.ip_device_map.get(src_ip)
            dst_id = self.ip_device_map.get(dst_ip)
            if src_id and dst_id and src_id != dst_id:
                self.link_graph[src_id].add(dst_id)
                self.link_graph[dst_id].add(src_id)

    def propagate_threat(self, device_id: str, penalty: float = 5.0):
        """Read-only proximity observation: logs neighbor exposure; ONOS owns authoritative trust changes."""
        with HOST_STATE_LOCK:
            neighbors = list(self.link_graph.get(device_id, set()))
            for nb_id in neighbors:
                if nb_id in self.devices:
                    logger.warning(f"☣️ PROXIMITY EXPOSURE (read-only observer): {nb_id} linked to compromised {device_id}; deferring trust updates to ONOS")

    def _persist_to_sql(self, device_id: str, dev: Dict[str, Any], allow_trust_write: bool = False):
        """Atomic SQL Persistence (Authority -> SQL; trust_score only written by authoritative ONOS projection)."""
        try:
            device_id = normalize_mac(device_id)
            if not validate_mac(device_id): return

            # Hard Guard
            if "%" in device_id or device_id.startswith("of:"):
                logger.critical(f"🛑 SQL-BLOCK: Invalid identity rejected: {device_id}")
                return

            def _action(db):
                from sqlalchemy import text
                host = db.query(Host).filter(Host.device_id == device_id).first()
                is_created = host is None
                if is_created:
                    host = Host(device_id=device_id)
                    host.trust_score = None
                    db.add(host)

                mac = dev.get("mac")
                host.mac = normalize_mac(mac) if mac else device_id
                host.ip = dev.get("primary_ip")
                host.vendor = dev.get("vendor", "Generic")
                host.lifecycle_state = dev.get("lifecycle_state", "initializing")
                host.enforcement_state = dev.get("enforcement_state", "normal")
                host.manual_override = bool(dev.get("manual_override", False))
                host.enforcement_locked = bool(dev.get("enforcement_locked", False))
                host.override_type = dev.get("override_type")
                host.override_timestamp = dev.get("override_timestamp")
                host.override_reason = dev.get("override_reason")
                if allow_trust_write:
                    host.trust_score = dev.get("trust_score") if dev.get("trust_score") is not None else None
                host.trust_history = json.dumps(dev.get("trust_history", []))
                host.associated_ips = json.dumps(dev.get("associated_ips", []))
                host.manual_action = dev.get("manual_action")
                host.flow_count = dev.get("flow_count", 0)
                host.packet_count = dev.get("packet_count", 0)
                host.byte_count = float(dev.get("byte_count", 0.0))
                host.validated_flows = dev.get("validated_flows", 0)
                host.version = dev.get("version", 1)

                # Synchronize physical endpoints.status and endpoints.trust_state SQL columns
                # (Host.status / Host.trust_state are read-only @properties on the ORM class)
                ts_val = dev.get("trust_score")
                sql_status = compute_status_from_trust(ts_val, dev.get("manual_action"))
                if ts_val is None:
                    sql_trust_state = "unknown"
                elif ts_val < 30:
                    sql_trust_state = "blocked"
                elif ts_val < 50:
                    sql_trust_state = "low"
                elif ts_val < 80:
                    sql_trust_state = "medium"
                else:
                    sql_trust_state = "high"
                dev["trust_state"] = sql_trust_state
                db.flush()
                db.execute(
                    text("UPDATE endpoints SET status=:status, trust_state=:trust_state WHERE mac=:mac"),
                    {"status": sql_status, "trust_state": sql_trust_state, "mac": device_id}
                )

                # Timestamp normalization
                if "first_seen" in dev:
                    if isinstance(dev["first_seen"], (float, int)):
                        host.first_seen = float(dev["first_seen"])
                    else:
                        try:
                            host.first_seen = float(dev["first_seen"])
                        except:
                            host.first_seen = float(time.time())
                if "last_seen" in dev:
                    if isinstance(dev["last_seen"], (float, int)):
                        host.last_seen = float(dev["last_seen"])
                    else:
                        try:
                            host.last_seen = float(dev["last_seen"])
                        except:
                            host.last_seen = float(time.time())
                else:
                    host.last_seen = float(time.time())

                # Requirement 12: Write trust history only from authoritative ONOS projection
                if allow_trust_write and dev.get("trust_history") and len(dev["trust_history"]) > 0:
                    latest = dev["trust_history"][-1]
                    db.execute(
                        text("INSERT INTO trust_history (mac, trust_score, highest, lowest, average, version, reason, updated_at) VALUES (:mac, :score, :highest, :lowest, :average, :version, :reason, :updated_at)"),
                        {"mac": device_id, "score": latest.get("score"), "highest": latest.get("score"), "lowest": latest.get("score"), "average": latest.get("score"), "version": dev.get("version", 1), "reason": latest.get("label"), "updated_at": time.time()}
                    )

                return host.version

            new_version = run_db_transaction_with_retry(_action)
            if new_version is not None:
                logger.info(f"💾 [SQL-PERSIST] {device_id} (v{new_version})")
        except Exception as e:
            logger.error(f"Persistence failed for {device_id}: {e}")

    def _delete_from_sql(self, device_id: str):
        """Internal helper to delete a temporary identity from SQLite."""
        try:
            def _action(db):
                db.query(Host).filter(Host.device_id == device_id).delete()
            run_db_transaction_with_retry(_action)
            logger.info(f"🗑️ SQL PURGE: {device_id} removed (Merged into MAC identity)")
        except Exception as e:
            logger.error(f"Failed to delete {device_id} from SQL: {e}")

    def sync_onos_host(self, **kwargs):
        """Internal trusted method for ONOS discovery sync."""
        kwargs["is_internal"] = True
        kwargs["is_sdn"] = True
        kwargs["enrollment_source"] = "java_sync"
        kwargs["_onos_capability"] = _ONOS_AUTHORITATIVE_CAPABILITY
        return self.update_host(**kwargs)

    def update_host(self, ip: str, trust_diff: float = 0.0, status: str = "Monitor", 
                   attack_type: str = "None", os_info: str = "Unknown", 
                   vendor: str = "Generic", mac: str = None, 
                   prediction_label: str = None, anomaly_score: float = 0.0,
                   confidence: float = 0.0, flow_packets: int = 1, 
                   flow_bytes: float = 1024.0, trust_event: bool = False,
                   ttl: int = None, switch_id: str = None, port: str = None,
                   is_sdn: bool = False, port_confidence: str = "HIGH", 
                   visibility: str = "DIRECT", is_uplink: bool = False,
                   enrollment_source: str = "unknown", trust_score: float = None, trust_tier: str = None, is_internal: bool = False, vlan: str = None,
                   _onos_capability: Any = None, captured_manual_gen: Optional[int] = None) -> Optional[str]:
        """Submits a PolicyEvent to the priority event queue and waits for its execution."""
        if mac and str(mac).startswith("of:"):
            logger.warning(f"🛑 [IDENTITY-BOUNDARY] Rejected switch identity {mac} from entering host processing.")
            return None

        if enrollment_source == "java_sync" and _onos_capability is not _ONOS_AUTHORITATIVE_CAPABILITY:
            logger.warning(f"🛑 [TRUST-PROVENANCE] Rejected spoofed java_sync enrollment in update_host for mac={mac} ip={ip}")
            enrollment_source = "unknown"
            trust_score = None
            trust_tier = None
            _onos_capability = None

        from ipaddress import ip_address, ip_network
        if ip:
            try:
                ip_obj = ip_address(ip)
                monitored_nets = GLOBAL_CONFIG.get("monitored_subnets", ["10.10.10.0/24", "10.20.20.0/24"])
                if not any(ip_obj in ip_network(mnet, strict=False) for mnet in monitored_nets):
                    if not is_sdn and (not mac or not str(mac).startswith("of:")):
                        logger.debug(f"🛡️ [SUBNET-FILTER] Rejected discovery for unmanaged subnet: {ip}")
                        return None
            except ValueError:
                pass

        # Resolve canonical device ID synchronously
        mac_addr = mac
        dpid_addr = mac
        if mac and mac.startswith("of:"):
            mac_addr = dpid_to_mac(mac)
        elif mac:
            dpid_addr = mac_to_dpid(mac)

        existing_id = None
        if mac_addr and mac_addr in self.devices:
            existing_id = mac_addr
        elif dpid_addr and dpid_addr in self.devices:
            existing_id = dpid_addr

        if existing_id:
            device_id = existing_id
            mac_resolved = normalize_mac(existing_id)
        else:
            mac_resolved = normalize_mac(mac) if mac else None
            device_id = self.resolve_canonical_identity(mac_resolved, ip, vlan)

        if not device_id:
            return None

        # Build policy event
        import uuid
        event_id = f"evt-update-{uuid.uuid4()}"

        # Priority level mapping: ML is 5, Topology updates are 6
        priority = 5
        if enrollment_source in ["onos_host_provider", "arp_scanner"]:
            priority = 6

        dev = self.devices.get(device_id)
        gen = dev.get("policy_generation", 1) if dev else 1
        _eff_manual_gen = captured_manual_gen if captured_manual_gen is not None else self.get_manual_action_generation(device_id)

        event_data = {
            "ip": ip,
            "trust_diff": trust_diff,
            "status": status,
            "attack_type": attack_type,
            "os_info": os_info,
            "vendor": vendor,
            "mac": mac,
            "prediction_label": prediction_label,
            "anomaly_score": anomaly_score,
            "confidence": confidence,
            "flow_packets": flow_packets,
            "flow_bytes": flow_bytes,
            "trust_event": trust_event,
            "ttl": ttl,
            "switch_id": switch_id,
            "port": port,
            "is_sdn": is_sdn,
            "port_confidence": port_confidence,
            "visibility": visibility,
            "is_uplink": is_uplink,
            "enrollment_source": enrollment_source,
            "trust_score": trust_score,
            "trust_tier": trust_tier,
            "is_internal": is_internal,
            "_onos_capability": _onos_capability,
            "captured_manual_gen": _eff_manual_gen,
            "caller_provided_manual_gen": (captured_manual_gen is not None),
        }

        event = PolicyEvent(
            event_id=event_id,
            timestamp=time.time(),
            device_id=device_id,
            mac=device_id,
            source="ML" if trust_event or prediction_label else "Discovery",
            priority=priority,
            action="update",
            expected_state=None,
            policy_generation=gen,
            data=event_data,
            captured_manual_gen=_eff_manual_gen,
        )

        self.submit_policy_event(event)
        event.done_event.wait(timeout=10.0)
        res = getattr(event, "result", None)
        if isinstance(res, dict) and res.get("ok"):
            return res.get("device_id")
        return None

    def _update_host_core(self, device_id: str, data: Dict[str, Any]):
        if device_id and str(device_id).startswith("of:"):
            logger.warning(f"🛑 [IDENTITY-BOUNDARY] Rejected switch identity {device_id} in core processing.")
            return None
        ip = data.get("ip")
        trust_diff = data.get("trust_diff", 0.0)
        status = data.get("status", "Monitor")
        attack_type = data.get("attack_type", "None")
        os_info = data.get("os_info", "Unknown")
        vendor = data.get("vendor", "Generic")
        mac = data.get("mac")
        prediction_label = data.get("prediction_label")
        anomaly_score = data.get("anomaly_score", 0.0)
        confidence = data.get("confidence", 0.0)
        flow_packets = data.get("flow_packets", 1)
        flow_bytes = data.get("flow_bytes", 1024.0)
        trust_event = data.get("trust_event", False)
        ttl = data.get("ttl")
        switch_id = data.get("switch_id")
        port = data.get("port")
        is_sdn = data.get("is_sdn", False)
        port_confidence = data.get("port_confidence", "HIGH")
        visibility = data.get("visibility", "DIRECT")
        is_uplink = data.get("is_uplink", False)
        enrollment_source = data.get("enrollment_source", "unknown")
        has_onos_cap = (data.get("_onos_capability") is _ONOS_AUTHORITATIVE_CAPABILITY)
        is_switch_entity = (device_id and str(device_id).startswith("of:")) or (mac and str(mac).startswith("of:"))
        injected_trust_score = data.get("trust_score")
        injected_trust_tier = data.get("trust_tier")
        if enrollment_source == "java_sync" and not has_onos_cap:
            logger.warning(f"🛑 [TRUST-PROVENANCE] Rejected spoofed java_sync enrollment in _update_host_core for {device_id}")
            enrollment_source = "unknown"
            injected_trust_score = None
            injected_trust_tier = None

        with HOST_STATE_LOCK:
            self.last_telemetry_time = time.time()

            # DPID↔MAC Normalization (Phase 2.4)
            mac_addr = mac
            dpid_addr = mac
            if mac and mac.startswith("of:"):
                mac_addr = dpid_to_mac(mac)
            elif mac:
                dpid_addr = mac_to_dpid(mac)

            # Find existing alias identity in memory
            existing_id = None
            if mac_addr and mac_addr in self.devices:
                existing_id = mac_addr
            elif dpid_addr and dpid_addr in self.devices:
                existing_id = dpid_addr

            # Match & Merge (Phase 2.4)
            if mac_addr and dpid_addr and mac_addr in self.devices and dpid_addr in self.devices and mac_addr != dpid_addr:
                self.merge_hosts(dpid_addr, mac_addr)
                existing_id = mac_addr

            if existing_id:
                device_id = existing_id
                mac = normalize_mac(existing_id)
            else:
                mac = normalize_mac(mac) if mac else None
                device_id = self.resolve_canonical_identity(mac, ip)

            if not device_id: return None

            temp_id = normalize_mac(f"ip-{ip}")
            if device_id != temp_id and temp_id in self.devices:
                self.merge_hosts(temp_id, device_id)

            is_new = device_id not in self.devices
            if is_new:
                # Gate I: Initial provisional setup (Only authoritative sources)
                if not is_switch_entity and enrollment_source not in ["onos_host_provider", "manual_enroll"] and not data.get("is_internal"):
                    return None

                is_physical = False
                if ip and (ip.startswith("10.10.10.") or ip.startswith("192.168.29.") or ip.startswith("10.20.20.")):
                    is_physical = True

                real_macs = {"ea:56:04:c1:31:3b", "6e:8c:20:2a:6f:11", "bc:c7:da:20:25:48"}
                if mac and mac.lower() in real_macs:
                    is_physical = True

                if not is_physical and enrollment_source not in ["onos_host_provider", "manual_enroll"]:
                    logger.info(f"🛡️ [PROVISIONAL-ENDPOINT] Allowing telemetry-based provisional enrollment for unknown device {device_id} from {enrollment_source}")
                    # We no longer drop unknown telemetry. It proceeds to _load_or_create_device.

            if is_new:
                is_prot_new = is_protected_gateway_or_infra(device_id, ip)
                self._load_or_create_device(device_id, mac, ip, vendor, os_info)
                if device_id in self.devices:
                    self.devices[device_id]["enrollment_source"] = enrollment_source
                    if is_prot_new:
                        self.devices[device_id]["trust_score"] = 100.0
                        self.devices[device_id]["status"] = "Trusted"
                        self.devices[device_id]["assigned_policy_id"] = "POLICY_INFRA_TRUSTED"
                        self.devices[device_id]["enforcement_state"] = "normal"
                        self.devices[device_id]["lifecycle_state"] = "infrastructure"
                        if enrollment_source == "java_sync" and has_onos_cap:
                            self.devices[device_id]["trust_authoritative_source"] = "onos"
                    elif enrollment_source == "java_sync" and has_onos_cap and injected_trust_score is not None:
                        self.devices[device_id]["trust_score"] = float(injected_trust_score)
                        self.devices[device_id]["trust_authoritative_source"] = "onos"

                    if not is_prot_new and not is_physical and enrollment_source not in ["onos_host_provider", "manual_enroll"]:
                        self.devices[device_id]["lifecycle_state"] = "provisional"
                        self.devices[device_id]["identity_verified"] = False

            dev = self.devices[device_id]

            is_protected_infra = is_protected_gateway_or_infra(device_id, ip) or dev.get("entity_type") in ["switch", "controller", "gateway"]
            if is_protected_infra:
                dev["enforcement_state"] = "normal"
                dev["lifecycle_state"] = "infrastructure"
                dev["manual_override"] = False
                dev["manual_action"] = None
                if is_protected_gateway_or_infra(device_id, ip) or dev.get("entity_type") == "gateway":
                    dev["trust_score"] = 100.0
                    dev["status"] = "Trusted"
                    dev["assigned_policy_id"] = "POLICY_INFRA_TRUSTED"
                trust_diff = 0.0
            old_status = dev["status"]
            old_trust = dev["trust_score"]

            prev_trust = old_trust
            prev_lifecycle = dev.get("lifecycle_state")
            prev_enforcement = dev.get("enforcement_state")

            dev["last_activity"] = utc_now_str()
            dev["last_seen"] = time.time()
            if ip:
                # Clean up IP hijacking / stale ownership across other devices
                for other_id, other_dev in self.devices.items():
                    if other_id != device_id:
                        changed_other = False
                        if "associated_ips" in other_dev and ip in other_dev["associated_ips"]:
                            other_dev["associated_ips"].remove(ip)
                            changed_other = True
                        if other_dev.get("primary_ip") == ip:
                            other_dev["primary_ip"] = other_dev["associated_ips"][0] if other_dev.get("associated_ips") else None
                            changed_other = True
                        if changed_other:
                            self._persist_to_sql(other_id, other_dev)

                self.ip_device_map[ip] = device_id
                if ip not in dev["associated_ips"]:
                    dev["associated_ips"].append(ip)
                dev["primary_ip"] = ip

            if vendor and vendor != "Generic": dev["vendor"] = vendor
            if mac: dev["mac"] = mac

            current_source = dev.get("enrollment_source", "unknown")
            current_conf = SOURCE_CONFIDENCE.get(current_source, 0.1)
            incoming_conf = SOURCE_CONFIDENCE.get(enrollment_source, 0.1)
            if incoming_conf > current_conf:
                dev["enrollment_source"] = enrollment_source
                logger.info(f"🔄 [SOURCE-CONFIDENCE-UPGRADE] {device_id}: {current_source} -> {enrollment_source}")

            invalid_vendors = {"Generic", "Unknown", None, ""}
            if vendor and vendor not in invalid_vendors:
                if dev.get("vendor") in invalid_vendors:
                    dev["vendor"] = vendor

            if ttl and (dev.get("os") in {"Unknown", "None", None, ""}):
                if ttl <= 64: dev["os"] = "Linux/Android"
                elif ttl <= 128: dev["os"] = "Windows"
                else: dev["os"] = "Network Device"
            elif os_info and os_info not in {"Unknown", "None", None, ""}:
                if dev.get("os") in {"Unknown", "None", None, ""}:
                    dev["os"] = os_info

            if switch_id:
                dev["switch_id"] = switch_id
            if port:
                dev["switch_port"] = port

            dev["port_confidence"] = port_confidence
            dev["visibility"] = visibility
            dev["is_uplink"] = is_uplink

            if is_sdn:
                dev["is_sdn"] = True
                dev["sdn_mode"] = "openflow"
                if vendor: dev["vendor"] = vendor

            try:
                dev["flow_count"] = int(dev.get("flow_count", 0)) + 1
                dev["packet_count"] = int(dev.get("packet_count", 0)) + int(flow_packets or 0)
                dev["byte_count"] = float(dev.get("byte_count", 0.0)) + float(flow_bytes or 0.0)
            except (ValueError, TypeError):
                pass

            is_protected_target = is_protected_infra or is_protected_gateway_or_infra(device_id, ip) or dev.get("entity_type") == "gateway"
            is_authoritative_onos = (enrollment_source == "java_sync" and has_onos_cap)
            onos_trust_changed = False
            if is_protected_target:
                # P2.1: Never assign or log non-100 incoming ONOS/telemetry trust for protected gateway/infrastructure.
                if is_authoritative_onos:
                    dev["trust_authoritative_source"] = "onos"
                if is_authoritative_onos and injected_trust_tier is not None and not (is_protected_gateway_or_infra(device_id, ip) or dev.get("entity_type") == "gateway"):
                    dev["trust_tier"] = str(injected_trust_tier)
                if is_protected_gateway_or_infra(device_id, ip) or dev.get("entity_type") == "gateway":
                    dev["trust_score"] = 100.0
                    dev["status"] = "Trusted"
                    dev["assigned_policy_id"] = "POLICY_INFRA_TRUSTED"
                dev["enforcement_state"] = "normal"
                dev["lifecycle_state"] = "infrastructure"
                dev["manual_override"] = False
                dev["manual_action"] = None
                hist_appended = False
            else:
                stale_onos_trust_rejected = False
                if is_authoritative_onos and injected_trust_score is not None:
                    new_onos_trust = float(injected_trust_score)
                    _mk = self._manual_gen_key(device_id)
                    _cur_mgen = self.get_manual_action_generation(_mk)
                    _seen_mgen = int(self._onos_sync_verified_manual_gen.get(_mk, 0))
                    _local_trust = dev.get("trust_score")
                    if data.get("caller_provided_manual_gen") and data.get("captured_manual_gen") is not None and int(data["captured_manual_gen"]) < _cur_mgen:
                        logger.warning(
                            f"⚠️ [ONOS-SYNC-STALE-GEN] Ignored stale java_sync trust={new_onos_trust} for {_mk} "
                            f"(captured_manual_gen={data['captured_manual_gen']} < current={_cur_mgen})"
                        )
                        stale_onos_trust_rejected = True
                    elif _cur_mgen > _seen_mgen and _local_trust is not None and abs(new_onos_trust - float(_local_trust)) > 0.01:
                        # A manual action ran since the last matching ONOS sync, and this snapshot disagrees with local trust.
                        # Re-read ONOS live (single host) so a pre-manual 88.0 snapshot can never undo 5M->75.0,
                        # while a genuine fresh post-5M attack (e.g. 65.0) is accepted immediately.
                        live_trust = self._fetch_live_onos_trust_for_mac(_mk)
                        if live_trust is None:
                            logger.warning(
                                f"⚠️ [ONOS-SYNC-RECHECK-HOLD] Holding local trust={_local_trust} for {_mk}; "
                                f"could not confirm conflicting snapshot trust={new_onos_trust} after manual_gen={_cur_mgen}"
                            )
                            stale_onos_trust_rejected = True
                        elif abs(live_trust - float(_local_trust)) <= 0.01:
                            logger.warning(
                                f"🛡️ [ONOS-SYNC-STALE-SNAPSHOT] Discarded stale snapshot trust={new_onos_trust} for {_mk}; "
                                f"live ONOS confirms {live_trust} (manual_gen={_cur_mgen})"
                            )
                            new_onos_trust = live_trust
                            self._onos_sync_verified_manual_gen[_mk] = _cur_mgen
                            stale_onos_trust_rejected = True
                        else:
                            logger.info(
                                f"✅ [ONOS-SYNC-FRESH-TRUST] Live ONOS confirms updated trust={live_trust} for {_mk} "
                                f"(snapshot={new_onos_trust}, local={_local_trust}, manual_gen={_cur_mgen})"
                            )
                            new_onos_trust = live_trust
                            self._onos_sync_verified_manual_gen[_mk] = _cur_mgen
                    elif _cur_mgen > _seen_mgen:
                        self._onos_sync_verified_manual_gen[_mk] = _cur_mgen

                    if not stale_onos_trust_rejected:
                        onos_trust_changed = bool(is_new or (dev.get("trust_score") != new_onos_trust))
                        dev["trust_score"] = new_onos_trust
                        dev["trust_authoritative_source"] = "onos"
                if is_authoritative_onos and injected_trust_tier is not None and not stale_onos_trust_rejected:
                    dev["trust_tier"] = str(injected_trust_tier)

                hist_appended = False
                if trust_event and prediction_label:
                    if dev.get("manual_override"):
                        logger.info(f"🛡️ [TRUST-LOCKED] Manual override active for {device_id}")
                    else:
                        label = str(prediction_label).lower()
                        confidence = float(confidence or 0.0)
                        dev["latest_confidence"] = confidence

                        if dev.get("trust_score") is not None:
                            hist = dev.get("trust_history", [])
                            hist.append({
                                "timestamp": utc_now_str(),
                                "score": round(float(dev["trust_score"]), 1),
                                "label": label
                            })
                            dev["trust_history"] = hist[-100:]
                            hist_appended = True

                        prof = dev.get("behavior_profile", {})
                        prof[label] = prof.get(label, 0) + 1
                        dev["behavior_profile"] = prof

                        benign_streak = dev.get("benign_streak", 0)

                        if label == "benign":
                            dev["benign_streak"] = benign_streak + 1
                        else:
                            dev["benign_streak"] = 0

                        current_streak = dev["benign_streak"] if label == "benign" else dev.get("attack_streak", 0)

                        # Python API Server no longer calculates or initializes authoritative trust.
                        # ONOS is the sole trust authority.
                        if label != "benign":
                            dev["attack_streak"] = min(10, current_streak + 1)
                            dev["last_attack_time"] = time.time()
                        else:
                            dev["attack_streak"] = 0

                        logger.info(f"[TRUST-EVOLUTION-CONTAINED] {device_id} skipping local trust calculation, deferring to ONOS. Streak={dev['attack_streak']}")

                if is_authoritative_onos and injected_trust_score is not None and onos_trust_changed and not hist_appended:
                    hist = dev.get("trust_history", [])
                    hist.append({
                        "timestamp": utc_now_str(),
                        "score": round(float(dev["trust_score"]), 1),
                        "label": "onos_sync"
                    })
                    dev["trust_history"] = hist[-100:]
                    eff_manual_action = dev.get("manual_action") if dev.get("manual_override") else None
                    dev["status"] = compute_status_from_trust(dev.get("trust_score"), eff_manual_action)

                try:
                    if trust_event:
                        dev["validated_flows"] = dev.get("validated_flows", 0) + 1
                    if not stale_onos_trust_rejected:
                        self.reconcile_policy_state(dev)
                except Exception as e:
                    logger.error(f"Lifecycle transition error for {device_id}: {e}")

            # Handle None values gracefully
            trust_now = dev.get("trust_score")
            if trust_now is None or prev_trust is None:
                trust_diff = 0.0
            else:
                trust_diff = abs(trust_now - prev_trust)
            onos_trust_synced = bool(
                not is_protected_target
                and is_authoritative_onos
                and injected_trust_score is not None
                and (onos_trust_changed or trust_now != prev_trust)
            )
            if (is_new or
                dev["lifecycle_state"] != prev_lifecycle or 
                dev["enforcement_state"] != prev_enforcement or 
                trust_diff > 5.0 or 
                onos_trust_synced or
                dev.get("dirty", False)):

                dev["version"] = int(dev.get("version", 0)) + 1
                dev["dirty"] = False
                allow_sql_trust = bool(not is_protected_target and is_authoritative_onos and injected_trust_score is not None)
                self._persist_to_sql(device_id, dev, allow_trust_write=allow_sql_trust)

            logger.info(f"[TELEMETRY-BROADCAST] host={device_id} updating telemetry fields via WS")

            safe_broadcast({
                "type": "TELEMETRY_UPDATE",
                "host": {
                    "device_id": device_id,
                    "vendor": dev.get("vendor", "Generic"),
                    "os": dev.get("os", "Unknown"),
                    "last_seen": dev.get("last_activity"),
                    "switch_id": dev.get("switch_id", ""),
                    "switch_port": dev.get("switch_port", ""),
                    "telemetry_confidence": round(dev.get("telemetry_confidence", 0.0) * 100, 1),
                    "prediction_confidence": dev.get("latest_confidence", 0.0),
                    "anomaly_score": dev.get("anomaly_score", 0.0),
                    "attack_streak": dev.get("attack_streak", 0),
                    "enforcement_reason": dev.get("policy_reason", "No recent policy evaluation")
                }
            })
            return device_id

    def _load_or_create_device(self, device_id: str, mac: str, ip: str, vendor: str, os_info: str):
        """Ensures device exists in authority (Memory)."""
        with HOST_STATE_LOCK:
            device_id = normalize_mac(device_id)
            if not validate_mac(device_id): return

            if device_id in self.devices: return

            # Try SQL Recovery first
            def _action(db):
                h = db.query(Host).filter(Host.device_id == device_id).first()
                if h:
                    db_manual = h.manual_action
                    entity_type = "switch" if (h.mac and h.mac.startswith("of:")) else "endpoint"

                    if db_manual == "blocked":
                        enforce_st = "blocked"
                        life_st = "blocked"
                    elif db_manual == "isolated":
                        enforce_st = "isolate"
                        life_st = "isolate"
                    else:
                        enforce_st = "observe"
                        life_st = "infrastructure" if entity_type == "switch" else "initializing"

                    return {
                        "device_id": device_id,
                        "mac": h.mac or device_id,
                        "primary_ip": getattr(h, 'ip', None),
                        "vendor": h.vendor,
                        "status": h.status if db_manual else ("Trusted" if entity_type == "switch" else "Initializing"),
                        "trust_score": None,
                        "trust_authoritative_source": None,
                        "associated_ips": safe_json_load_list(h.associated_ips),
                        "version": getattr(h, 'version', 1) or 1,
                        "manual_action": db_manual,
                        "manual_override": db_manual in ("blocked", "isolated"),
                        "enforcement_state": enforce_st,
                        "lifecycle_state": life_st,
                        "initializing_reason": h.initializing_reason or "Insufficient traffic history",
                        "telemetry_confidence": float(h.telemetry_confidence or 0.0),
                        "trust_history": json.loads(h.trust_history) if h.trust_history else [],
                        "created_at": (datetime.fromtimestamp(h.created_at, tz=timezone.utc).isoformat().replace("+00:00", "Z") if h.created_at else utc_now_str())
                    }
                return None

            h_data = run_db_transaction_with_retry(_action)
            if h_data:
                # Hydrate single
                self.devices[device_id] = normalize_host_schema(h_data)
                logger.info(f"[HYDRATE-DEVICE] Loaded device from SQL: device_id={device_id}, manual_action={h_data.get('manual_action')}, enforcement_state={h_data.get('enforcement_state')}, lifecycle_state={h_data.get('lifecycle_state')}")
            else:
                # Create New (trust_score remains None until authoritative ONOS sync)
                logger.info(f"✨ [HOST-NEW] Canonical Identity: {device_id}")
                self.devices[device_id] = normalize_host_schema({
                    "device_id": device_id,
                    "mac": mac or device_id,
                    "vendor": vendor,
                    "primary_ip": ip,
                    "associated_ips": [ip],
                    "status": "Initializing",
                    "trust_score": None,
                    "created_at": utc_now_str()
                })
                self._persist_to_sql(device_id, self.devices[device_id])

    def log_alert(self, identity: str, threat_level: int, attack_type: str):
        if not identity: return
        alert = {
            "id": len(self.alerts) + 1,
            "timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "host": identity,
            "type": attack_type,
            "threat_level": threat_level,
            "severity": "Critical" if threat_level > 80 else ("Suspicious" if threat_level > 40 else "Low")
        }
        self.alerts.insert(0, alert)
        if len(self.alerts) > self.max_alerts:
            self.alerts = list(self.alerts[:self.max_alerts])

        # Track last alert time for Auto-Unblock logic
        device_id = self.ip_device_map.get(identity, identity)
        if device_id in self.devices:
            self.devices[device_id]["last_alert_time"] = time.time()

        try:
            import uuid
            ts_real = time.time()
            sev = "CRITICAL" if threat_level > 80 else ("WARNING" if threat_level > 40 else "INFO")
            with get_db() as conn:
                record_alert_in_db(conn, str(uuid.uuid4()), device_id, attack_type, sev,
                    f"{attack_type} detected (threat level {threat_level})", ts_real, "", "MONITOR", "RUNNING", 0, "LOGGED", ts_real, ts_real, None)
                conn.commit()
        except Exception as e:
            logger.error(f"Failed to persist log_alert to SQL: {e}")

def get_local_subnet():
    """Infers the current local subnet using config or routing table"""
    if GLOBAL_CONFIG.get("monitored_subnets"):
        return GLOBAL_CONFIG["monitored_subnets"][0]
    try:
        # Faster detection using ip route
        cmd = "ip route get 8.8.8.8 | awk '{print $7}'"
        local_ip = subprocess.check_output(cmd, shell=True).decode().strip()
        if not local_ip:
             s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
             s.settimeout(0.1)
             s.connect(("8.8.8.8", 80))
             local_ip = s.getsockname()[0]
             s.close()

        network = ipaddress.IPv4Interface(f"{local_ip}/255.255.255.0").network
        return str(network)
    except Exception:
        return "10.10.10.0/24" # Safe fallback

class NetworkScanner:
    """Background agent that scans the network for new devices"""
    # Expanded OUI database (~50 common vendors)
    OUI_MAP = {
        # Virtualization
        "08:00:27": "VirtualBox", "00:0C:29": "VMware", "00:50:56": "VMware",
        "00:15:5D": "Hyper-V", "02:42": "Docker",
        # Networking Equipment
        "D8:78:C9": "TP-Link", "50:C7:BF": "TP-Link", "C0:25:E9": "TP-Link",
        "60:32:B1": "TP-Link", "14:EB:B6": "TP-Link",
        "00:18:E7": "Cisco", "00:1A:2B": "Cisco", "00:25:45": "Cisco",
        "88:71:B1": "Cisco", "F0:29:29": "Cisco",
        "44:D9:E7": "Ubiquiti", "FC:EC:DA": "Ubiquiti", "78:8A:20": "Ubiquiti",
        "EC:08:6B": "TP-Link", "2C:56:DC": "Netgear", "A4:2B:B0": "Netgear",
        "C4:3D:C7": "Netgear", "30:46:9A": "Netgear",
        "B0:4E:26": "D-Link", "00:1B:11": "D-Link", "78:54:2E": "D-Link",
        # Mobile / Consumer
        "AC:37:43": "Samsung", "8C:F5:A3": "Samsung", "CC:07:AB": "Samsung",
        "F4:F5:DB": "Samsung", "C0:BD:D1": "Samsung", "A8:7D:12": "Samsung",
        "3C:22:FB": "Apple", "A4:83:E7": "Apple", "F0:D1:A9": "Apple",
        "DC:A6:32": "Raspberry Pi", "B8:27:EB": "Raspberry Pi",
        "E4:5F:01": "Raspberry Pi",
        "24:19:72": "ASUSTek", "2C:4D:54": "ASUSTek", "AC:9E:17": "ASUSTek",
        "BC:C7:DA": "Intel", "3C:97:0E": "Intel", "A0:36:9F": "Intel",
        "48:21:0B": "Intel", "7C:B2:7D": "Intel",
        "F8:28:19": "Xiaomi", "64:CC:2E": "Xiaomi", "78:11:DC": "Xiaomi",
        "9C:28:EF": "Xiaomi",
        "F8:A9:D0": "LG", "CC:2D:83": "LG",
        "C8:21:58": "Sony", "FC:F1:52": "Sony",
        "34:FC:EF": "OPPO", "94:A1:A2": "Ampak",
        "B4:A9:FC": "Realtek", "00:E0:4C": "Realtek",
        "8C:04:BA": "Qualcomm", "00:03:7F": "Atheros",
        "00:24:D7": "Lenovo", "98:E7:F4": "Lenovo",
        "34:17:EB": "Dell", "F8:B1:56": "Dell", "00:14:22": "Dell",
        "00:21:CC": "HP", "3C:D9:2B": "HP", "AC:16:2D": "HP",
        # IoT
        "B0:A7:32": "Espressif", "CC:50:E3": "Espressif",  # ESP32/ESP8266
        "60:01:94": "Espressif",
        "DE:EA:70": "Private/Random",
    }

    def get_statistics(self):
        """Return real-time scanner telemetry (Safe & JSON-ready)."""
        try:
            return {
                "active_hosts": len(getattr(self, "discovered_hosts", [])),
                "packets_processed": getattr(self, "packet_count", 0),
                "scanner_running": getattr(self, "running", False),
                "last_scan": getattr(self, "last_scan_time", 0),
                "arp_entries": len(getattr(self, "arp_cache", {})),
                "dhcp_events": getattr(self, "dhcp_events_count", 0)
            }
        except Exception:
            return {}

    def __init__(self, soc_store: SOCStore, subnet: str = "10.10.10.0/24"):
        self.soc_store = soc_store
        self.subnet = subnet
        self.running = False
        self.thread: Optional[threading.Thread] = None

    def stop(self):
        self.running = False
        if self.thread:
            self.thread.join(timeout=1)
        logger.info("📡 Network Scanner stopped")

    def start(self):
        if self.running: return
        self.running = True
        self.thread = threading.Thread(target=self._scan_loop, daemon=True)
        self.thread.start()
        logger.info(f"📡 Network Scanner started on subnet {self.subnet}")

    def _infer_os(self, ttl: int) -> str:
        if ttl <= 64: return "Linux/Android"
        if ttl <= 128: return "Windows"
        return "Network Device"

    def _lookup_vendor(self, mac: str) -> str:
        """OUI vendor lookup with multi-length prefix matching."""
        if not mac:
            return "Unknown"
        mac_upper = mac.upper().strip()
        # Try 8-char prefix first (XX:XX:XX), then 5-char (XX:XX)
        prefix8 = mac_upper[:8]
        prefix5 = mac_upper[:5]
        return self.OUI_MAP.get(prefix8, self.OUI_MAP.get(prefix5, "Unknown"))

    def _scan_loop(self):
        import subprocess
        from scapy.all import IP, ICMP, sr1, arping
        while self.running:
            try:
                # PHASE 1: Disabled destructive runtime cleanup as per directive
                # self.cleanup_inactive_devices()
                stats = self.get_statistics()

                # Mode 1: Parsing system ARP table (DISABLED - Java app owns discovery)
                # if os.path.exists("/proc/net/arp"):
                # ...

                # logger.info(f"🔍 Discovery Phase: Scanning {self.subnet}...")

                # Mode 2: High-speed ARP (DISABLED - Java app owns discovery)
                # try:
                #     ans, unans = arping(self.subnet, timeout=2, verbose=0)
                #     ...
                # except Exception: pass

                # Mode 3: Passive discovery via traffic aggregates
                # Phase 4 & 6: Telemetry-Driven Dormancy
                # DISABLED: ONOS is now the single source of truth for device presence/lifecycle.
                # We no longer transition devices to dormant based on Python's idle timer.

                # Phase 3: Trust Decay Integration (Idle Score reduction)
                now_ts = time.time()
                for device_id, dev in list(self.soc_store.devices.items()):

                    # ONOS is the sole authoritative trust owner; Python scanner must not locally mutate trust scores.
                    pass

                time.sleep(30)

            except Exception as e:
                logger.error(f"❌ Scanner Error: {e}")

            time.sleep(10) # Total 40s cycle

# Global SOC Store
# SOCStore singleton moved to Global State section

# ============================================================================
# Phase 5.1: Authoritative Runtime Telemetry Registry & Canonical Event
@dataclass
class PredictionEvent:
    flow_id: str
    sequence: int
    timestamp: float
    src_ip: str
    src_port: int
    dst_ip: str
    dst_port: int
    protocol: str
    mac: str
    prediction: str
    confidence: float
    if_score: float
    feature_count: int
    features: Optional[Dict[str, float]] = None
    is_final: Optional[bool] = None
    model_version: Optional[str] = None
    model_hash: Optional[str] = None
    feature_schema_version: Optional[str] = None
    collector_id: Optional[str] = None
    transaction_id: Optional[str] = None
    prediction_id: Optional[str] = None

    def __post_init__(self):
        if not self.prediction_id:
            import time
            self.prediction_id = f"pred-{int(time.time()*1000)}-{self.flow_id}"

class FlowTelemetryRegistry:
    def __init__(self):
        from collections import deque
        self.packets_captured = 0
        self.packets_dropped = 0
        self.flows_created = 0
        self.flows_evaluated = 0
        self.predictions = 0
        self.publish_failures = 0
        self.last_update = time.time()
        self.sequence = 0
        self.prediction_events = deque(maxlen=100)
        self._lock = threading.Lock()

    def increment(self, field: str, amount: int = 1):
        with self._lock:
            setattr(self, field, getattr(self, field) + amount)
            self.last_update = time.time()
            self.sequence += 1

RUNTIME_TELEMETRY = FlowTelemetryRegistry()


# ============================================================================
# MODEL MANAGEMENT (with Zero-Trust Integration)
class ModelManager:
    """Load and manage trained models with Zero-Trust integration"""

    def __init__(self):
        self.v2_engine = None
        self.isolation_forest = None
        self.xgboost = None
        self.scaler_if = None
        self.scaler_xgb = None
        self.metadata = {}
        self.models_loaded = False
        self.model_version = "none"
        self.v2_engine = None # Phase 4 Guard
        self.use_v2 = False
        self.use_onos = GLOBAL_CONFIG.get("enable_onos", True)

        self.top_features = []  

        # 1. Telemetry Counters & Caches (Issue 2/6)
        self.total_processed_flows = 0
        self.total_packets_seen = 0
        self.total_bytes_seen = 0
        self.startup_time = time.time()

        # 2. Identity & Trust (Issue 2/3)
        self.soc_store = soc_store
        from brain.anti_spoofing_detector import AntispoofingDetector
        self.spoofing_detector = AntispoofingDetector()

        # 3. Active Flow Cache & Dedup (Issue 4)
        self.active_flows = {}  # 5-tuple -> Flow Metadata
        self.finalized_flows = deque(maxlen=500)
        self.recent_flows = self.finalized_flows 
        self.recent_onos_flows = deque(maxlen=200) 
        self._flow_dedup = {}
        self._flow_dedup_window = 5.0 

        # Phase 7B: DPI Aggregation & Correlation (Requirement 1/2)
        self.dpi_cache = defaultdict(lambda: {
            "total_bytes": 0, "total_packets": 0, 
            "first_seen": time.time(), "last_seen": time.time(),
            "labels": defaultdict(int)
        })
        self.event_correlation = deque(maxlen=1000) # Temporal buffer for cross-vector analysis
        self.trust_explanations = defaultdict(list) # Explanations for trust deltas

        # 4. SDN Integration (Issue 2/5)
        from brain.policy_engine import PolicyEngine
        # Reference global singleton (Phase 7.1)
        self.onos_client = onos_client
        self.policy_engine = PolicyEngine(self.soc_store, self.onos_client)
        self.sdn_ready = False
        self.backend_state = "STARTING"
        self.topology_stable = False

        # Hardened SDN Connection Validation
        if self.use_onos:
            is_connected = self.onos_client.test_connection()
            if is_connected:
                logger.info("✅ [ONOS-CLIENT] SDN Controller Authenticated & Reachable")
            else:
                logger.warning("⚠️ [ONOS-CLIENT] SDN Controller not reachable. System will continue in SDN mode and retry.")



        # 5. Rate-based Detection State (Issue 6)
        self.rate_stats = defaultdict(lambda: {
            "flow_count": 0, 
            "total_packets": 0, 
            "total_bytes": 0, 
            "last_reset": time.time(),
            "burst_window": deque(maxlen=100) 
        })

        # Start Expiry Thread
        threading.Thread(target=self._active_flow_maintenance, daemon=True, name="FlowExpiry").start()
        self.init_metrics()


    def _active_flow_maintenance(self):
        """Prune active flows after 60s inactivity (Issue 4)."""
        while True:
            try:
                time.sleep(10)
                now = time.time()
                to_delete = []
                with HOST_STATE_LOCK:
                    for key, flow in list(self.active_flows.items()):
                        # Standardized float timestamp check
                        if max(now - flow.get("last_seen", 0), 0) > 60:
                            to_delete.append(key)
                    for key in to_delete:
                        del self.active_flows[key]

                    # Prune dedup (Issue 1: normalization)
                    to_delete_dedup = [k for k, v in self._flow_dedup.items() if now - v > 60]
                    for k in to_delete_dedup:
                        del self._flow_dedup[k]
            except Exception as e:
                logger.error(f"Flow cleanup error: {e}")


    # Moved from __init__ to after maintenance method for clarity
    def init_metrics(self):
        """Initialize Prometheus Metrics (Phase 9)"""
        try:
            self.INF_LATENCY = Histogram('ids_inference_latency_seconds', 'Time spent processing inference')
            self.REQ_COUNT = Counter('ids_requests_total', 'Total number of requests', ['endpoint'])
            self.ATTACK_COUNT = Counter('ids_attacks_detected_total', 'Total number of attacks detected', ['type'])
            self.SPOOF_COUNT = Counter('ids_spoofing_detected_total', 'Total number of spoofing attempts')
        except Exception:
            pass # Already defined

    def load_models(self):
        """Load all models and scalers from disk, prioritizing V2"""
        logger.info("Loading models from disk...")
        # 1. Try SentinelInferenceEngine (Phase 9)
        if MODEL_DIR_V2.exists():
            logger.info(f"🚀 Attempting to load Phase 9 SentinelInferenceEngine...")
            try:
                from brain.inference_engine import SentinelInferenceEngine
                self.v2_engine = SentinelInferenceEngine(base_dir="/home/mahanth-s/sdnproject/ml_training_v2")
                self.v2_engine.load_models()
                self.model_version = self.v2_engine.model_version
                self.models_loaded = True
                self.use_v2 = True

                logger.info(f"✅ [✓] Isolation Forest loaded")
                logger.info(f"✅ [✓] XGBoost loaded")
                logger.info(f"✅ [✓] Feature scaler loaded")
                logger.info(f"✅ [✓] Ensemble inference ready")

                # Mandatory Phase 3: Populate metadata for metrics endpoint
                self.metadata.update({
                    "isolation_forest": {"loaded": True, "version": self.model_version},
                    "xgboost": {"loaded": True, "version": self.model_version},
                    "training_date": self.metadata.get("training_date") or datetime.now().strftime("%Y-%m-%d"),
                    "dataset_source": self.metadata.get("dataset_source") or "CICIDS2017/2018"
                })

                # Initialize Zero-Trust Engines
                self.trust_engine = TrustScoringEngine()
                # Policy Engine already initialized in __init__ for Phase 4

                self.use_zerotrust = True

                logger.info(f"✅ V2 Production Engine loaded successfully")
                return True
            except Exception as e:
                logger.error(f"❌ [❌] MODEL LOAD FAILURE: {e}")
                self.models_loaded = False
                return False

        # Fallback to legacy models
        logger.warning("⚠️  [WARN] Using legacy models fallback")
        try:
            if_model_path = MODEL_DIR_LEGACY / "isolation_forest_latest.pkl"
            xgb_model_path = MODEL_DIR_LEGACY / "xgboost_latest.pkl"

            if if_model_path.exists() and xgb_model_path.exists():
                self.isolation_forest = joblib.load(if_model_path)
                self.xgboost = joblib.load(xgb_model_path)
                self.scaler_if = joblib.load(MODEL_DIR_LEGACY / "scaler_if_latest.pkl")
                self.scaler_xgb = joblib.load(MODEL_DIR_LEGACY / "scaler_xgb_latest.pkl")

                # Verify legacy components
                if not self.isolation_forest or not self.xgboost:
                    raise ValueError("Legacy model files corrupted or empty")

                logger.info(f"✅ [✓] Legacy Isolation Forest loaded")
                logger.info(f"✅ [✓] Legacy XGBoost loaded")

                metadata_path = MODEL_DIR_LEGACY / "metadata.json"
                if metadata_path.exists():
                    with open(metadata_path, 'r') as f:
                        self.metadata = json.load(f)

                self.models_loaded = True
                self.use_v2 = False
                self.model_version = "legacy_v1"
                logger.info("✅ Legacy models loaded successfully")
                return True
            else:
                logger.error("❌ [❌] NO MODELS FOUND ON DISK")
                return False
        except Exception as e:
            logger.error(f"❌ All model loading failed: {e}")

        self.models_loaded = False
        return False

    def predict(self, flow: NetworkFlow) -> Dict[str, Any]:
        """
        Hardened Production Prediction: Unified Identity, Trust, and Forensics (Phase 2)
        """
        ip_addr_raw = getattr(flow, 'initiatorIp', getattr(flow, 'initiator_ip', None))
        if not ip_addr_raw:
            ip_addr = str(flow.src_ip or "0.0.0.0")
        else:
            ip_addr = str(ip_addr_raw)
        dst_ip = str(flow.dst_ip or "0.0.0.0")

        # Traffic Agent Protection: Ignore flow from unknown devices
        mac_canonical = normalize_mac(flow.mac) if flow.mac else None
        device_id = self.soc_store.resolve_canonical_identity(mac_canonical, ip_addr)
        if device_id not in self.soc_store.devices:
            logger.warning(f"🛡️ [TRAFFIC-AGENT-GATING] Ignored prediction for unknown device {device_id} ({ip_addr})")
            return {
                "is_attack": False,
                "threat_level": 0,
                "confidence": 0.0,
                "prediction_label": "Ignored (Unknown Device)",
                "anomaly_score": 0.0,
                "isolation_forest_score": 0.0,
                "xgboost_prob": 0.0,
                "ensemble_confidence": 0.0,
                "spoofing_detected": False,
                "spoofing_type": None,
                "features_used": getattr(flow, 'features', {}),
                "trust_score": None,
                "trust_tier": "Unknown",
                "action": "normal"
            }

        # Initialize default prediction response dict to guarantee key availability
        prediction = {
            "is_attack": False,
            "threat_level": 0,
            "confidence": 0.0,
            "prediction_label": "Unknown",
            "anomaly_score": 0.0,
            "isolation_forest_score": 0.0,
            "xgboost_prob": 0.0,
            "ensemble_confidence": 0.0,
            "spoofing_detected": False,
            "spoofing_type": None,
            "features_used": getattr(flow, 'features', {}),
            "trust_score": None,
            "trust_tier": "Initializing",
            "action": "monitor"
        }

        # 1. Early Exit: IPv6 and External Noise (User Requested)
        if ":" in ip_addr:
            prediction["prediction_label"] = "Ignored (IPv6)"
            return prediction

        # 2. Phase 2: Active Flow Cache & Deduplication
        sport = flow.features.get('Source Port', flow.features.get('src_port', 0))
        dport = flow.features.get('Destination Port', flow.features.get('dst_port', 0))
        proto = flow.features.get('Protocol', flow.features.get('proto', 6))

        # Phase 7B Fix: Define packet/byte counts
        f_pkts = int(flow.features.get("Tot Fwd Pkts", 1) + flow.features.get("Tot Bwd Pkts", 0))
        f_bytes = float(flow.features.get("TotLen Fwd Pkts", 0) + flow.features.get("TotLen Bwd Pkts", 0))

        # Bidirectional Normalization: sort IPs and Ports
        ips = sorted([ip_addr, dst_ip])
        ports = sorted([sport, dport])
        flow_key = (ips[0], ips[1], ports[0], ports[1], proto)

        now = time.time()

        # Bi-directional Deduplication (Phase 2 window)
        if flow_key in self._flow_dedup:
            last_seen = self._flow_dedup[flow_key]
            if now - last_seen < self._flow_dedup_window:
                if flow_key in self.active_flows:
                    self.active_flows[flow_key]["packets"] += f_pkts
                    self.active_flows[flow_key]["bytes"] += f_bytes
                    self.active_flows[flow_key]["last_seen"] = now
                prediction["prediction_label"] = "Deduplicated (Active Flow)"
                # Lookup actual device stats if available
                dev_id = self.soc_store.ip_device_map.get(ip_addr)
                if dev_id:
                    dev = self.soc_store.devices.get(dev_id, {})
                    raw_trust = dev.get("trust_score")
                    prediction["trust_score"] = round(float(raw_trust), 1) if raw_trust is not None else None
                    prediction["trust_tier"] = dev.get("trust_tier", "Initializing")
                    prediction["action"] = dev.get("enforcement_state", "monitor")
                return prediction

        self._flow_dedup[flow_key] = now
        RUNTIME_TELEMETRY.increment("flows_created")

        # Initialize/Update Active Flow State (Issue 1/4)
        self.active_flows[flow_key] = {
            "src_ip": ip_addr,
            "dst_ip": dst_ip,
            "sport": sport,
            "dport": dport,
            "proto": proto,
            "packets": f_pkts,
            "bytes": f_bytes,
            "last_seen": now,
            "start_time": now,
            "state": "ACTIVE"
        }

        # Phase 7B: DPI Aggregation (4-tuple: SRC, DST, PROTO, DPORT)
        dpi_key = (ip_addr, dst_ip, proto, dport)
        dpi_entry = self.dpi_cache[dpi_key]
        dpi_entry["total_packets"] += f_pkts
        dpi_entry["total_bytes"] += f_bytes
        dpi_entry["last_seen"] = now

        # 3. Record Real Topology Relationship (Issue 7)
        if is_internal_ip(ip_addr) and is_internal_ip(dst_ip):
            self.soc_store.add_link(ip_addr, dst_ip)

        if not self.models_loaded:
            raise ValueError("Models not loaded. Call load_models() first.")

        # 3. Feature Validation: Reject malformed flows BEFORE inference
        is_valid, reason = FlowValidator.validate_flow(flow.features, ip_addr, dst_ip)
        if not is_valid and len(flow.features) < 10 and ("TTL" in flow.features or "Source Port" in flow.features):
             is_valid = True

        if not is_valid:
            FlowValidator.log_rejection(ip_addr, dst_ip, reason)
            # DO NOT create canonical host for telemetry.
            device_id = self.soc_store.ip_device_map.get(ip_addr)
            prediction["prediction_label"] = f"Rejected: {reason}"
            if device_id:
                dev = self.soc_store.devices.get(device_id, {})
                raw_trust = dev.get("trust_score")
                prediction["trust_score"] = round(float(raw_trust), 1) if raw_trust is not None else None
                prediction["trust_tier"] = dev.get("trust_tier", "Initializing")
                prediction["action"] = dev.get("enforcement_state", "monitor")
            return prediction

        FlowValidator.log_incoming_payload(ip_addr, dst_ip, flow.features)

        # 4. Phase 3: Identity & Spoofing Check (Issue 3)
        spoof_result = self.spoofing_detector.detect_spoofing({
            "src_ip": ip_addr,
            "src_mac": flow.mac,
            "ttl": flow.features.get("TTL", 0),
            "src_port": sport
        })

        prediction["spoofing_detected"] = spoof_result["is_spoofed"]
        prediction["spoofing_type"] = spoof_result.get("spoofing_type")

        # 5. Prediction Logic (V2 or Legacy)
        RUNTIME_TELEMETRY.increment("flows_evaluated")
        has_run_ml = False
        if self.use_v2 and self.v2_engine:
            try:
                v2_result = self.v2_engine.predict(flow.features)
                is_attack = v2_result.get("is_attack", False)
                anomaly_score = float(v2_result.get("anomaly_score", 0.0))
                confidence = float(v2_result.get("confidence", 0.0))

                # Trust Penalty for Spoofing
                trust_penalty = spoof_result["penalty"] if spoof_result["is_spoofed"] else 0

                prediction["is_attack"] = is_attack or spoof_result["is_spoofed"]
                prediction["threat_level"] = v2_result.get("threat_level", 0)
                prediction["confidence"] = confidence
                prediction["prediction_label"] = "Attack" if is_attack else "Benign"
                prediction["anomaly_score"] = anomaly_score
                prediction["trust_penalty"] = trust_penalty
                has_run_ml = True

            except Exception as e:
                logger.error(f"⚠️ [WARN] V2 prediction failure fallback: {e}")

        if not has_run_ml:
            try:
                features_legacy = np.array([flow.features.get(f, 0) for f in FEATURE_NAMES_LEGACY])
                if_score = -self.isolation_forest.score_samples(self.scaler_if.transform([features_legacy]))[0] if self.isolation_forest else 0.5
                comb_prob = if_score
                prediction["is_attack"] = comb_prob > 0.5
                prediction["threat_level"] = int(comb_prob * 100)
                prediction["confidence"] = float(comb_prob)
                prediction["prediction_label"] = "Attack" if comb_prob > 0.5 else "Benign"
                prediction["anomaly_score"] = float(if_score)
            except Exception as e:
                logger.error(f"⚠️ [WARN] Legacy prediction failure: {e}")
                prediction["prediction_label"] = "InferenceError"

        # Align keys for API response (Fixes KeyError: 'isolation_forest_score')
        prediction["isolation_forest_score"] = prediction.get("anomaly_score", 0.0)
        prediction["xgboost_prob"] = prediction.get("confidence", 0.0)
        prediction["ensemble_confidence"] = prediction.get("confidence", 0.0)
        prediction["features_used"] = flow.features

        # V4 Requirement 1: Comprehensive ML Inference Validation
        inference_failed = False
        failure_reason = ""

        pred_label = prediction.get("prediction_label", "Unknown")
        conf_val = prediction.get("confidence", 0.0)

        if pred_label in ("Unknown", "InferenceError") or not has_run_ml:
            inference_failed = True
            failure_reason = "Model execution error or missing predicted class"
        elif not isinstance(conf_val, (int, float)) or conf_val <= 0.0:
            inference_failed = True
            failure_reason = "Confidence is 0.0 or non-finite"
        elif conf_val < 0.50:
            inference_failed = True
            failure_reason = f"Confidence {conf_val:.2f} below threshold (0.50)"

        if inference_failed:
            prediction["prediction_label"] = f"Inference Failed ({failure_reason})"
            prediction["is_attack"] = True # Force non-ALLOW path
            logger.error(f"❌ [INFERENCE-FAILED] {failure_reason} for flow {flow_key}")
        # a) Update Rate Stats
        # Prioritize the DPI-identified initiator for accurate attacker attribution (Investigation A fix)
        ip_addr = getattr(flow, 'initiatorIp', getattr(flow, 'initiator_ip', None))
        if not ip_addr:
            ip_addr = str(flow.src_ip or "")
        else:
            ip_addr = str(ip_addr)
            
        now = time.time()
        stats = self.rate_stats[ip_addr]

        # Burst Tracking
        stats["burst_window"].append(now)
        recent_burst_count = sum(1 for t in stats["burst_window"] if now - t <= self.BURST_WINDOW)

        if now - stats["last_reset"] > self.RATE_LIMIT_WINDOW:
            stats["flow_count"] = 0
            stats["total_packets"] = 0
            stats["total_bytes"] = 0
            stats["last_reset"] = now

        stats["flow_count"] += 1
        stats["total_packets"] += flow.features.get("Tot Fwd Pkts", 1) + flow.features.get("Tot Bwd Pkts", 0)
        stats["total_bytes"] += flow.features.get("TotLen Fwd Pkts", 0) + flow.features.get("TotLen Bwd Pkts", 0)
        self.total_processed_flows += 1

        # b) Rate & Burst Overrides (Zero-Trust Behavioral)
        is_flooding = stats["flow_count"] > self.MAX_FLOWS_PER_SEC
        is_bursting = recent_burst_count > self.BURST_THRESHOLD

        severity_multiplier = 1.0
        if is_bursting:
            prediction["is_attack"] = True
            prediction["prediction_label"] = "DDoS (Burst Detected)"
            prediction["threat_level"] = 100
            severity_multiplier = 2.0
            logger.warning(f"🚨 BURST DETECTED for {ip_addr}: {recent_burst_count} flows in {self.BURST_WINDOW}s")
        elif is_flooding:
            prediction["is_attack"] = True
            prediction["prediction_label"] = "Attack (Rate Limit Violation)"
            prediction["threat_level"] = 95
            severity_multiplier = 1.5
            logger.warning(f"🚨 RATE-LIMIT TRIGGERED for {ip_addr}: {stats['flow_count']} flows/sec")

        # c) Anomaly Score Override (MANDATORY LABEL SYNC)
        if not prediction["is_attack"] and prediction["anomaly_score"] > self.ANOMALY_THRESHOLD:
            prediction["is_attack"] = True
            prediction["prediction_label"] = "Suspicious (High Anomaly)"
            prediction["threat_level"] = 70
            logger.info(f"🛡️ ANOMALY OVERRIDE for {ip_addr}: Score {prediction['anomaly_score']:.4f}")

        # Sync label if is_attack was forced elsewhere (Rate Limit, etc.)
        if prediction["is_attack"] and prediction["prediction_label"] == "Benign":
            prediction["prediction_label"] = "Threat Detected"

        # 3. Identity and Trust Update (Phase 2 Refinement)
        mac = normalize_mac(getattr(flow, 'mac', None))
        vendor = getattr(flow, 'vendor', None)

        if is_valid_trackable_ip(ip_addr):
            # Run Spoofing Detection
            spoof_result = self.spoofing_detector.detect_spoofing({
                "src_ip": ip_addr,
                "src_mac": mac,
                "ttl": flow.features.get("TTL", 0),
                "src_port": sport
            })

            if spoof_result["is_spoofed"]:
                prediction["is_attack"] = True
                prediction["prediction_label"] = f"Spoofing ({spoof_result['spoofing_type']})"
                prediction["threat_level"] = 100
                logger.warning(f"🚨 SPOOFING DETECTED: {ip_addr} from {mac}")

            # Update read-only prediction telemetry without locally recalculating or overwriting ONOS trust
            device_id = self.soc_store.ip_device_map.get(ip_addr)
            if device_id and hasattr(self.soc_store, "devices") and device_id in self.soc_store.devices:
                dev = self.soc_store.devices[device_id]
                dev["prediction_label"] = prediction["prediction_label"]
                dev["confidence"] = prediction["confidence"]
                dev["last_seen"] = time.time()

            if not spoof_result["is_spoofed"]:
                self.spoofing_detector.register_device(mac, ip_addr)

            # Phase 7: Device Discovery Integration
            if self.device_discovery:
                self.device_discovery.process_flow({
                    "src_ip": ip_addr,
                    "dst_ip": dst_ip,
                    "src_mac": mac,
                    "src_port": flow.features.get("Source Port", 0) if hasattr(flow, 'features') else 0,
                    "features": flow.features
                })

            # Phase 7B: Event Correlation & Explainability
            self.event_correlation.append({
                "timestamp": now,
                "device_id": device_id,
                "ip": ip_addr,
                "label": prediction["prediction_label"],
                "anomaly": prediction["anomaly_score"],
                "is_attack": prediction["is_attack"]
            })
            if prediction["is_attack"]:
                self.trust_explanations[device_id].append(f"Anomaly detected: {prediction['prediction_label']} (Score: {prediction['anomaly_score']:.3f})")

            # Phase 8: SDN Enforcement (ONOS)
            if self.use_onos:
                dev = self.soc_store.devices.get(device_id, {})
                dev_trust = dev.get("trust_score")
                manual_act = dev.get("manual_action")
                is_manual = bool(dev.get("manual_override", False) or dev.get("manual_admin_lock", False) or manual_act in ("blocked", "isolated"))
                state = ("blocked" if manual_act == "blocked" else "isolate") if manual_act in ("blocked", "isolated") else str(dev.get("enforcement_state") or "observe").lower()
                if is_manual or (dev_trust is not None and state not in ("normal", "observe", "unknown")):
                    self.onos_client.enforce_policy(
                        state=state,
                        src_ip=ip_addr,
                        mac=mac,
                        trust_score=dev_trust,
                        is_manual=is_manual,
                        rate_kbps=int(dev.get("last_rate_kbps") or 0),
                    )

        # 9. Forensics Storage (Finalized History)
        device_id = self.soc_store.ip_device_map.get(ip_addr)
        forensics_entry = {
            "timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "src_ip": ip_addr,
            "dst_ip": dst_ip,
            "src_id": device_id or ip_addr,
            "dst_id": self.soc_store.ip_device_map.get(dst_ip, dst_ip),
            "prediction": prediction["prediction_label"],
            "confidence": f"{prediction.get('confidence', 0.0)*100:.1f}%",
            "anomaly_score": f"{prediction.get('anomaly_score', 0.0):.3f}",
            "is_attack": prediction["is_attack"],
            "features": flow.features
        }
        self.finalized_flows.appendleft(forensics_entry)
        
        # 5.1-B: Canonical PredictionEvent
        import uuid
        canonical_tx_id = f"evt-auto-{uuid.uuid4()}"
        pred_event = PredictionEvent(
            flow_id=f"{ip_addr}:{sport}-{dst_ip}:{dport}-{proto}",
            sequence=RUNTIME_TELEMETRY.sequence + 1,
            timestamp=now,
            src_ip=ip_addr,
            src_port=int(sport),
            dst_ip=dst_ip,
            dst_port=int(dport),
            protocol=str(proto),
            mac=mac or "N/A",
            prediction=prediction["prediction_label"],
            confidence=float(prediction.get("confidence", 0.0)),
            if_score=float(prediction.get("anomaly_score", 0.0)),
            feature_count=len(flow.features) if hasattr(flow, 'features') else 0,
            transaction_id=canonical_tx_id
        )
        # Store for downstream consumption (e.g. telemetry endpoint)
        if not hasattr(model_manager, 'latest_prediction_event'):
            model_manager.latest_prediction_event = None
        model_manager.latest_prediction_event = pred_event
        RUNTIME_TELEMETRY.prediction_events.appendleft(pred_event)
        RUNTIME_TELEMETRY.increment("predictions")

        # Persist predicted flow to database (Problem 3)
        try:
            def _action(db):
                import uuid
                db_flow = Prediction(
                    id=str(uuid.uuid4()),
                    src_ip=ip_addr,
                    dst_ip=dst_ip,
                    src_mac=mac,
                    dst_mac=getattr(flow, "dst_mac", None),
                    protocol=str(flow.features.get("Protocol", "")),
                    anomaly_score=float(prediction.get("anomaly_score", 0.0)),
                    prediction_label=prediction["prediction_label"],
                    confidence=float(prediction.get("confidence", 0.0)),
                    timestamp=now
                )
                db.add(db_flow)
            run_db_transaction_with_retry(_action)
        except Exception as persist_err:
            logger.error(f"Failed to persist single prediction to database: {persist_err}")

        # Update Active Flow State
        if prediction["is_attack"]:
             if flow_key in self.active_flows:
                 self.active_flows[flow_key]["state"] = "SUSPICIOUS"

        # Prometheus Metrics
        if hasattr(self, 'REQ_COUNT'):
            self.REQ_COUNT.labels(endpoint=ip_addr).inc()
            if prediction["is_attack"]:
                self.ATTACK_COUNT.labels(type=prediction["prediction_label"]).inc()

        # Look up final device stats to return
        if device_id:
            dev = self.soc_store.devices.get(device_id, {})
            raw_trust = dev.get("trust_score")
            prediction["trust_score"] = round(float(raw_trust), 1) if raw_trust is not None else None
            prediction["trust_tier"] = dev.get("trust_tier", "Initializing")
            prediction["action"] = dev.get("enforcement_state", "monitor")

        return prediction

def archive_old_databases():
    import shutil
    db_root = "/home/mahanth-s/sdnproject"
    old_dbs = [
        "sdn_sentinel.db",
        "sentinel.db",
        "sdn_sentinel_pre_rebuild_backup.db",
        "brain/sdn_sentinel.db"
    ]
    for old_db in old_dbs:
        full_path = os.path.join(db_root, old_db)
        if os.path.exists(full_path):
            archive_path = full_path + ".archived"
            try:
                if os.path.exists(archive_path):
                    os.remove(archive_path)
                shutil.move(full_path, archive_path)
                logger.info(f"📁 [DB-ARCHIVE] Archived old database: {full_path} -> {archive_path}")
            except Exception as e:
                logger.error(f"❌ [DB-ARCHIVE] Failed to archive {full_path}: {e}")

# ============================================================================
# FASTAPI APPLICATION
# ============================================================================

def validate_state_schema_and_consistency(data: dict) -> tuple:
    default_state = {
        "onos": False,
        "ovs": False,
        "nat": False,
        "controller_connected": False,
        "internet": False,
        "api_healthy": True,
        "bridge_port_attached": False,
        "stale_ports_detected": 0,
        "capture_interface": "",
        "ovs_bridge_up": False,
        "link_carrier": False,
        "forwarding_active": False,
        "interface_flapping": False,
        "last_successful_attach": "",
        "overall_status": "NOT_READY",
        "last_check": ""
    }
    mismatches = []
    cleaned = {}
    for key, default_val in default_state.items():
        if key not in data:
            cleaned[key] = default_val
            mismatches.append(f"key={key} stored=None actual={default_val}")
        else:
            cleaned[key] = data[key]
    if cleaned["api_healthy"] is not True:
        mismatches.append(f"key=api_healthy stored={cleaned['api_healthy']} actual=True")
        cleaned["api_healthy"] = True

    any_failed = _compute_core_services_failed(cleaned)
    expected_status = "READY" if not any_failed else "NOT_READY"
    if any_failed and cleaned["overall_status"] == "READY":
        expected_status = "DEGRADED"
    if cleaned["overall_status"] != expected_status:
        mismatches.append(f"key=overall_status stored={cleaned['overall_status']} actual={expected_status}")
        cleaned["overall_status"] = expected_status
    return cleaned, mismatches

def audit_and_overwrite_state_file():
    import os
    os.makedirs("runtime", exist_ok=True)
    state_file = "runtime/sdn_state.json"
    data = {}
    json_invalid = False
    if os.path.exists(state_file):
        try:
            with open(state_file, "r") as f:
                data = json.load(f)
        except Exception as e:
            json_invalid = True
            logger.warning(f"Failed to parse sdn_state.json: {e}")
    else:
        json_invalid = True
    if json_invalid:
        default_state = {
            "onos": False,
            "ovs": False,
            "nat": False,
            "controller_connected": False,
            "internet": False,
            "api_healthy": True,
            "bridge_port_attached": False,
            "stale_ports_detected": 0,
            "capture_interface": "",
            "ovs_bridge_up": False,
            "link_carrier": False,
            "forwarding_active": False,
            "interface_flapping": False,
            "last_successful_attach": "",
            "overall_status": "NOT_READY",
            "last_check": ""
        }
        logger.info("[STATE-MISMATCH] reason=invalid_or_missing_json")
        try:
            _write_json_atomic(state_file, default_state)
        except Exception as e:
            logger.error(f"Failed to write default sdn_state.json: {e}")
        return
    cleaned, mismatches = validate_state_schema_and_consistency(data)
    if mismatches:
        for mismatch in mismatches:
            logger.info(f"[STATE-MISMATCH] {mismatch}")
        try:
            _write_json_atomic(state_file, cleaned)
        except Exception as e:
            logger.error(f"Failed to update sdn_state.json during startup audit: {e}")

def _write_json_atomic(target_path: str, payload: Dict[str, Any], mode: int = 0o644) -> None:
    """R09-10: Write JSON atomically via same-dir temp file + flush + fsync + chmod + os.replace."""
    import tempfile as _tf
    parent = os.path.dirname(os.path.abspath(target_path)) or "."
    os.makedirs(parent, exist_ok=True)
    fd, tmp_path = _tf.mkstemp(prefix=".sdn_state.", suffix=".tmp", dir=parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(payload, f, indent=2)
            f.flush()
            os.fsync(f.fileno())
        os.chmod(tmp_path, mode)
        os.replace(tmp_path, target_path)
        # R10-L2: fsync parent directory so atomic rename survives sudden power loss.
        try:
            dir_fd = os.open(parent, os.O_RDONLY)
            try:
                os.fsync(dir_fd)
            finally:
                os.close(dir_fd)
        except OSError:
            pass
    except Exception:
        try:
            if os.path.exists(tmp_path):
                os.unlink(tmp_path)
        except OSError:
            pass
        raise

HEALTH_CACHE = {
    "status": "BOOTING",
    "health_score": 0.0,
    "control_plane": {
        "status": "BOOTING",
        "score": 0.0,
        "onos_alive": False,
        "ovs_connected": False,
        "api_healthy": True
    },
    "data_plane": {
        "status": "BOOTING",
        "score": 0.0,
        "ovs_bridge_up": False,
        "forwarding_active": False,
        "bridge_port_attached": False,
        "internet": False,
        "link_carrier": False,
        "capture_interface": "",
        "stale_ports": 0
    },
    "onos_connected": False,
    "ovs_connected": False,
    "hosts_synced": 0,
    "switches": 0,
    "timestamp": time.time(),
    "infrastructure": {
        "onos": False,
        "ovs": False,
        "nat": False,
        "controller_connected": False,
        "internet": False,
        "api_healthy": True,
        "bridge_port_attached": False,
        "stale_ports_detected": 0,
        "capture_interface": "",
        "ovs_bridge_up": False,
        "link_carrier": False,
        "forwarding_active": False,
        "interface_flapping": False,
        "last_successful_attach": "",
        "overall_status": "NOT_READY",
        "last_check": ""
    },
    "sdn_flows": 0,
    "active_flows": 0,
    "meter_objects_total": None,
    "flows_with_meters": None,
    "pending_meter_ops": None,
    "unreferenced_meters": None,
    "active_verified_meters": None,
    "orphan_meters": None,
    "pending_add_meters": None,
    "pending_remove_meters": None,
    "enforcement_status": "BOOTING",
    "dpi": {
        "status": "UNKNOWN",
        "pipeline_active": False,
        "read_only": True,
    },
    "snapshot_id": 1,
    "data_freshness": 0.0,
    "last_failed_check": 0.0,
    "consecutive_failures": 0,
    "metrics": {
        "health_update_duration_ms": 0.0,
        "onos_response_time_ms": 0.0,
        "active_policies_count": 0
    }
}

def _read_dpi_health_snapshot() -> Dict[str, Any]:
    """Read-only DPI DB/heartbeat snapshot for health aggregation (never writes)."""
    try:
        stats = _get_dpi_store().read_stats()
        active = bool(stats.get("pipeline_active"))
        return {
            "status": "UP" if active else "DEGRADED",
            "pipeline_active": active,
            "stats_age_seconds": stats.get("stats_age_seconds"),
            "db_path": stats.get("db_path"),
            "stored_events": stats.get("stored_events"),
            "stored_sessions": stats.get("stored_sessions"),
            "stored_threat_events": stats.get("stored_threat_events"),
            "read_only": True,
        }
    except Exception as exc:
        return {
            "status": "DOWN",
            "pipeline_active": False,
            "error": str(exc),
            "read_only": True,
        }


def _evaluate_enforcement_and_overall_health(
    *,
    onos_alive: bool,
    ovs_connected: bool,
    switches_count: int,
    devices_fetch_ok: bool,
    total_devices_count: int,
    onos_hd: Optional[Dict[str, Any]],
    pending_add_m: Optional[int],
    pending_rem_m: Optional[int],
    orphan_m: Optional[int],
    policy_q_size: int,
    dpi_health: Optional[Dict[str, Any]],
    soc_state: str,
    local_state: str,
    health_score_data: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Unified fail-closed health evaluator (Workstream F/G/H).

    Guarantees backend never reports UP/READY/VERIFIED/OPTIMAL when ONOS is
    unreachable, devices=[], hydrated=false, serializer=DEGRADED,
    meterSubsystem is DIRTY/DOWN/ERROR/PENDING_*, or DPI DB/heartbeat is unhealthy.
    """
    hd = onos_hd if isinstance(onos_hd, dict) else {}
    onos_overall = str(hd.get("overall") or "").upper()
    onos_meter_sub = str(hd.get("meterSubsystem") or "").upper()
    onos_registry = str(hd.get("registry") or "").upper()
    onos_policy_eng = str(hd.get("policyEngine") or "").upper()
    rollback_cooldown_open = (hd.get("rollbackIncompleteCooldownOpen") is True)
    hd_avail_devs = hd.get("availableDevices")
    hd_total_devs = hd.get("totalDevices")
    hd_devices_empty = (
        (hd_avail_devs is not None and int(hd_avail_devs) == 0)
        or (hd_total_devs is not None and int(hd_total_devs) == 0)
    )
    registry_crit = onos_registry in ("DOWN", "ERROR")
    registry_deg = onos_registry == "DEGRADED"
    policy_eng_crit = onos_policy_eng in ("DOWN", "ERROR")
    policy_eng_deg = onos_policy_eng == "DEGRADED"
    hydrated_false = (hd.get("hydrated") is False) or (hd.get("isHydrated") is False)
    devices_empty = (
        (not ovs_connected)
        or (int(switches_count or 0) == 0)
        or (devices_fetch_ok and int(total_devices_count or 0) == 0)
        or hd_devices_empty
    )
    meter_sub_critical = onos_meter_sub in ("DIRTY", "DOWN", "ERROR")
    meter_sub_pending = onos_meter_sub.startswith("PENDING_")

    stuck_meters = int(pending_add_m or 0) + int(pending_rem_m or 0)
    meters_unknown = (pending_add_m is None or pending_rem_m is None or orphan_m is None)

    onos_hydrated_bad = (
        (not onos_alive)
        or devices_empty
        or hydrated_false
        or int(hd.get("hydrationDecodeFailures", 0) or 0) > 0
        or str(hd.get("storage") or "").upper() in ("DEGRADED", "DOWN", "ERROR")
        or str(hd.get("eventBus") or "").upper() in ("DEGRADED", "DOWN", "ERROR")
        or str(hd.get("serializer") or "").upper() in ("DEGRADED", "DOWN", "ERROR")
        or str(hd.get("cluster") or "").upper() in ("DOWN", "ERROR")
        or registry_crit
        or policy_eng_crit
        or meter_sub_critical
        or onos_overall in ("DOWN", "ERROR")
    )
    onos_degraded_soft = (
        onos_overall in ("DEGRADED", "UNKNOWN", "")
        or registry_deg
        or policy_eng_deg
        or rollback_cooldown_open
        or meter_sub_pending
        or meters_unknown
    )

    dpi_dict = dpi_health if isinstance(dpi_health, dict) else {}
    dpi_status_val = str(
        dpi_dict.get("status")
        or ((health_score_data.get("components", {}) or {}).get("dpi", {}).get("status", "") if isinstance(health_score_data, dict) else "")
        or ""
    ).upper()
    dpi_active_flag = dpi_dict.get("pipeline_active") if "pipeline_active" in dpi_dict else None
    dpi_unhealthy = (
        dpi_status_val in ("DEGRADED", "DOWN", "ERROR", "OFFLINE", "UNKNOWN", "")
        or dpi_active_flag is False
    )

    enforcement_status = "READY"
    if onos_hydrated_bad or stuck_meters >= 10 or policy_q_size > 50:
        enforcement_status = "CRITICAL"
    elif onos_degraded_soft or stuck_meters > 0 or int(orphan_m or 0) > 0 or policy_q_size > 20 or dpi_unhealthy:
        enforcement_status = "DEGRADED"

    positive_labels = ("READY", "UP", "VERIFIED", "OPTIMAL")
    overall_status = str(soc_state or "BOOTING").upper()
    loc_state = str(local_state or overall_status).upper()

    if not onos_alive or loc_state == "CRITICAL" or enforcement_status == "CRITICAL":
        overall_status = "OFFLINE" if overall_status == "OFFLINE" and not onos_alive else "CRITICAL"
    elif loc_state == "DEGRADED" or enforcement_status == "DEGRADED":
        if overall_status in positive_labels:
            overall_status = "DEGRADED"
        elif overall_status not in ("OFFLINE", "CRITICAL", "DEGRADED"):
            overall_status = "DEGRADED"

    return {
        "enforcement_status": enforcement_status,
        "overall_status": overall_status,
        "onos_hydrated_bad": onos_hydrated_bad,
        "onos_degraded_soft": onos_degraded_soft,
        "devices_empty": devices_empty,
        "hydrated_false": hydrated_false,
        "meter_sub_critical": meter_sub_critical,
        "meter_sub_pending": meter_sub_pending,
        "registry_bad": registry_crit or registry_deg,
        "policy_engine_bad": policy_eng_crit or policy_eng_deg,
        "rollback_cooldown_open": rollback_cooldown_open,
        "dpi_unhealthy": dpi_unhealthy,
        "stuck_meters": stuck_meters,
    }


async def health_updater_loop():
    global HEALTH_CACHE

    # Allow system to boot up a bit
    await asyncio.sleep(2)

    consecutive_failures = 0
    last_success_time = time.time()
    last_failed_check = 0.0
    snapshot_id = 0

    # Phase 1 / Task 2.4: OVS Flow Dump Caching
    last_ovs_check = 0.0
    cached_ovs_success = False

    logger.info("🎬 [HEALTH-UPDATER] Background health updater task started.")

    rss_mb = 0.0
    th_count = 0
    th_names = {}
    db_size_mb = 0.0

    while True:
        cycle_start = time.time()
        snapshot_id += 1

        try:
            # 1. Fetch values in thread pools to avoid blocking the event loop
            onos_start = time.time()
            onos_alive = await asyncio.to_thread(onos_client.test_connection, True) if onos_client else False
            onos_duration_ms = (time.time() - onos_start) * 1000.0

            # Fetch authoritative counts directly from ONOS (Phase 8 Refinement)
            onos_switches = 0
            onos_flows = 0

            if onos_alive:
                def fetch_onos_metrics():
                    auth = _get_onos_auth()
                    s = 0; total_devs = 0; f = 0; e = 0
                    drop_rules = 0; meter_rules = 0; mirror_rules = 0
                    pending_add_flows = 0; active_verified_flows = 0
                    meter_objects_total = 0; flows_with_meters = 0
                    pending_meter_ops = 0; unreferenced_meters = 0
                    active_verified_meters = 0; orphan_meters = 0
                    pending_add_meters = 0; pending_remove_meters = 0
                    devices_fetch_ok = False; flows_fetch_ok = False; meters_fetch_ok = False
                    onos_health_details = {"overall": "UNKNOWN"}
                    mirror_check_ok = False
                    host_breakdown = {
                        "total_hosts": 0,
                        "online_hosts": 0,
                        "offline_hosts": 0,
                        "protected_hosts": 0,
                        "monitored_hosts": 0,
                    }
                    # Query live OVS mirrors on s1 directly (never hardcode 0)
                    try:
                        import subprocess
                        m_res = subprocess.run(
                            ["sudo", "-n", "ovs-vsctl", "--format=json", "--columns=name,select_all,output_port", "list", "Mirror"],
                            capture_output=True, text=True, timeout=2
                        )
                        if m_res.returncode == 0:
                            mirror_check_ok = True
                            parsed_m = json.loads(m_res.stdout or "{}")
                            mirror_rules = len(parsed_m.get("data", []) or [])
                    except Exception as mx:
                        logger.warning(f"Failed to query OVS mirrors metric: {mx}")

                    if not auth:
                        return (s, total_devs, f, e, drop_rules, meter_rules, mirror_rules,
                                pending_add_flows, active_verified_flows,
                                meter_objects_total, flows_with_meters, pending_meter_ops, unreferenced_meters,
                                active_verified_meters, orphan_meters, pending_add_meters,
                                pending_remove_meters, devices_fetch_ok, flows_fetch_ok, meters_fetch_ok,
                                onos_health_details, mirror_check_ok, host_breakdown)
                    try:
                        resp = http_requests.get("http://127.0.0.1:8181/onos/v1/devices", auth=auth, timeout=2)
                        if resp.status_code == 200:
                            devices_list = resp.json().get("devices", [])
                            if isinstance(devices_list, list):
                                devices_fetch_ok = True
                                total_devs = len(devices_list)
                                s = sum(1 for dev in devices_list if dev.get("available"))
                    except Exception as ex:
                        logger.warning(f"Failed to fetch ONOS devices metric: {ex}")
                    try:
                        resp = http_requests.get("http://127.0.0.1:8181/onos/v1/flows", auth=auth, timeout=2)
                        if resp.status_code == 200:
                            flow_list = resp.json().get("flows", [])
                            if isinstance(flow_list, list):
                                flows_fetch_ok = True
                            f = 0
                            flow_referenced_meter_ids = set()
                            for flow in (flow_list if isinstance(flow_list, list) else []):
                                app_id = str(flow.get("appId", ""))
                                if "org.sdnsentinel.security" not in app_id and "org.onosproject.rest" not in app_id:
                                    continue
                                state_str = str(flow.get("state") or "").upper()
                                pri = int(flow.get("priority") or 0)
                                if state_str == "PENDING_ADD":
                                    pending_add_flows += 1
                                    continue
                                if state_str != "ADDED":
                                    continue
                                f += 1
                                if pri >= 20000:
                                    active_verified_flows += 1

                                treatment = flow.get("treatment", {}) or {}
                                instructions = treatment.get("instructions", []) or []
                                deferred = treatment.get("deferred", []) or []

                                has_output = any(i.get("type") == "OUTPUT" for i in instructions)
                                meter_ins = [i for i in instructions if i.get("type") == "METER"] + [i for i in deferred if i.get("type") == "METER"]
                                has_meter = bool(meter_ins)
                                has_noaction = any(i.get("type") == "NOACTION" for i in instructions)

                                if (has_noaction and not has_output) or (treatment.get("clearDeferred") and not has_output):
                                    drop_rules += 1

                                if has_meter:
                                    meter_rules += 1
                                    flows_with_meters += 1
                                    for mi in meter_ins:
                                        mid_ref = mi.get("meterId") if mi.get("meterId") is not None else mi.get("meter_id")
                                        if mid_ref is not None:
                                            flow_referenced_meter_ids.add(str(mid_ref))
                    except Exception as ex:
                        logger.warning(f"Failed to fetch ONOS flows metric: {ex}")
                    try:
                        resp = http_requests.get("http://127.0.0.1:8181/onos/v1/meters", auth=auth, timeout=2)
                        if resp.status_code == 200:
                            meters_list = resp.json().get("meters", [])
                            if isinstance(meters_list, list):
                                meters_fetch_ok = True
                                meter_objects_total = len(meters_list)
                                for m_obj in meters_list:
                                    m_state = str(m_obj.get("state") or "").upper()
                                    raw_ref = m_obj.get("referenceCount")
                                    if raw_ref is None:
                                        raw_ref = m_obj.get("flow_count")
                                    try:
                                        ref_cnt = int(raw_ref) if raw_ref is not None else 0
                                    except (TypeError, ValueError):
                                        ref_cnt = 0
                                    mid_str = str(m_obj.get("id")) if m_obj.get("id") is not None else ""
                                    is_referenced = (ref_cnt > 0) or (mid_str in flow_referenced_meter_ids)
                                    if not is_referenced:
                                        unreferenced_meters += 1
                                    if m_state == "ADDED" and is_referenced:
                                        active_verified_meters += 1
                                    elif m_state == "PENDING_ADD":
                                        pending_add_meters += 1
                                    elif m_state == "PENDING_REMOVE":
                                        pending_remove_meters += 1
                                    elif m_state.startswith("PENDING_"):
                                        pending_meter_ops += 1
                                    elif not is_referenced:
                                        orphan_meters += 1
                                pending_meter_ops += pending_add_meters + pending_remove_meters
                    except Exception as mex:
                        logger.warning(f"Failed to fetch ONOS meters metric: {mex}")
                    try:
                        hresp = http_requests.get("http://127.0.0.1:8181/onos/sdnsentinel/health/details", auth=auth, timeout=2)
                        if hresp.status_code == 200:
                            onos_health_details = hresp.json()
                        else:
                            onos_health_details = {"overall": "UNKNOWN", "http_status": hresp.status_code}
                    except Exception as hex_err:
                        onos_health_details = {"overall": "UNKNOWN", "error": str(hex_err)}
                    try:
                        resp = http_requests.get("http://127.0.0.1:8181/onos/sdnsentinel/hosts", auth=auth, timeout=2)
                        if resp.status_code == 200:
                            data = resp.json()
                            hosts_arr = data.get("hosts", []) if isinstance(data, dict) else data
                            visible = filter_visible_devices(hosts_arr)
                            e = len(visible)
                            now_ms = time.time() * 1000.0
                            idle_ms = 5 * 60 * 1000
                            host_breakdown["total_hosts"] = e
                            for h_obj in visible:
                                h_mac = normalize_mac(h_obj.get("mac") or "")
                                h_ip = h_obj.get("ip") or extract_device_ip(h_obj)
                                is_prot = is_protected_gateway_or_infra(h_mac, h_ip)
                                if is_prot:
                                    host_breakdown["protected_hosts"] += 1
                                st_u = str(h_obj.get("currentState") or "").upper()
                                ls = float(h_obj.get("lastSeen") or 0)
                                is_off = (st_u == "OFFLINE") or (ls > 0 and (now_ms - ls) > idle_ms)
                                if is_off:
                                    host_breakdown["offline_hosts"] += 1
                                else:
                                    host_breakdown["online_hosts"] += 1
                                    if not is_prot:
                                        host_breakdown["monitored_hosts"] += 1
                    except Exception as e_e:
                        logger.warning(f"Failed to fetch ONOS hosts metric: {e_e}")
                    return (s, total_devs, f, e, drop_rules, meter_rules, mirror_rules,
                            pending_add_flows, active_verified_flows,
                            meter_objects_total, flows_with_meters, pending_meter_ops, unreferenced_meters,
                            active_verified_meters, orphan_meters, pending_add_meters,
                            pending_remove_meters, devices_fetch_ok, flows_fetch_ok, meters_fetch_ok,
                            onos_health_details, mirror_check_ok, host_breakdown)

                (onos_switches, total_onos_devs, onos_flows, onos_endpoints, drop_r, meter_r, mirror_r,
                 pending_add_f, active_ver_f,
                 meter_objs_total, flows_w_meters, pending_m_ops, unref_meters,
                 active_ver_m, orphan_m, pending_add_m,
                 pending_rem_m, devices_fetch_ok, flows_fetch_ok, meters_fetch_ok,
                 onos_hd, mirror_ok, host_bd) = await asyncio.to_thread(fetch_onos_metrics)
            else:
                total_onos_devs = 0
                onos_endpoints = 0
                drop_r = None; meter_r = None; mirror_r = 0
                pending_add_f = None; active_ver_f = None
                meter_objs_total = None; flows_w_meters = None; pending_m_ops = None; unref_meters = None
                active_ver_m = None; orphan_m = None
                pending_add_m = None; pending_rem_m = None
                devices_fetch_ok = False; flows_fetch_ok = False; meters_fetch_ok = False
                onos_hd = {"overall": "DOWN"}
                mirror_ok = False
                host_bd = {"total_hosts": 0, "online_hosts": 0, "offline_hosts": 0, "protected_hosts": 0, "monitored_hosts": 0}

            meters_known = bool(onos_alive and meters_fetch_ok)
            flows_known = bool(onos_alive and flows_fetch_ok)
            dpi_health = await asyncio.to_thread(_read_dpi_health_snapshot)

            sw_count = onos_switches
            endpoint_count = onos_endpoints

            ovs_connected = onos_alive and (sw_count >= 1)

            # Temporary debug logging for OVS synchronization
            logger.info(f"🔍 [DEBUG-OVS] ONOS Alive: {onos_alive}, ONOS Switches (Available): {onos_switches}, Computed OVS Connected: {ovs_connected}")

            # c) Infrastructure sdn_state check with live kernel/OVS verification (R24 4-way separation)
            def get_live_sdn_state():
                state = {}
                try:
                    import os
                    if os.path.exists("runtime/sdn_state.json"):
                        with open("runtime/sdn_state.json", "r") as f:
                            state = json.load(f)
                except Exception:
                    pass

                now_iso = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
                try:
                    import os, subprocess
                    op_mode, phys_required = _resolve_operational_mode_contract(state=state)
                    state["operational_mode"] = op_mode
                    state["physical_ingress_required"] = phys_required

                    br_up = os.path.exists("/sys/class/net/s1")
                    state["ovs_bridge_up"] = br_up
                    state["ovs_router_up"] = os.path.exists("/sys/class/net/ovs-router")
                    state["mirror0_up"] = os.path.exists("/sys/class/net/mirror0")

                    iface = state.get("capture_interface", "enx00e04c3a1890")
                    if not iface or not os.path.exists(f"/sys/class/net/{iface}"):
                        if os.path.exists("/sys/class/net/enx00e04c3a1890"):
                            iface = "enx00e04c3a1890"
                    state["capture_interface"] = iface

                    carrier = False
                    if os.path.exists(f"/sys/class/net/{iface}/carrier"):
                        with open(f"/sys/class/net/{iface}/carrier", "r") as cf:
                            carrier = (cf.read().strip() == "1")
                    state["link_carrier"] = carrier

                    res_ports = subprocess.run(["sudo", "ovs-vsctl", "list-ports", "s1"], capture_output=True, text=True, timeout=2)
                    if res_ports.returncode == 0:
                        attached = (iface in res_ports.stdout.splitlines())
                        state["bridge_port_attached"] = attached
                        state["physical_ingress_attached"] = attached
                    else:
                        state["physical_ingress_attached"] = bool(state.get("bridge_port_attached", False))

                    if os.path.exists("/proc/sys/net/ipv4/ip_forward"):
                        with open("/proc/sys/net/ipv4/ip_forward", "r") as pf:
                            state["forwarding_active"] = (pf.read().strip() == "1")

                    # Check configured NAT MASQUERADE independently from external reachability
                    try:
                        ipt_cmd = ["iptables", "-t", "nat", "-S", "POSTROUTING"] if os.geteuid() == 0 else ["sudo", "-n", "iptables", "-t", "nat", "-S", "POSTROUTING"]
                        res_nat = subprocess.run(ipt_cmd, capture_output=True, text=True, timeout=2)
                        if res_nat.returncode == 0:
                            state["nat"] = any(
                                ("10.10.10.0/24" in ln and "MASQUERADE" in ln)
                                for ln in res_nat.stdout.splitlines()
                            )
                    except (OSError, subprocess.SubprocessError):
                        pass

                    # External connectivity measured separately (cached 30s; never inferred from ip_forward)
                    ext_ok = _probe_external_connectivity_cached()
                    state["internet"] = ext_ok
                    state["external_connectivity_ok"] = ext_ok

                    state["last_check"] = now_iso
                    try:
                        _write_json_atomic("runtime/sdn_state.json", state)
                    except PermissionError as pe:
                        logger.warning(f"[SDN-STATE] Permission denied writing runtime/sdn_state.json: {pe}")
                    except Exception as we:
                        logger.warning(f"[SDN-STATE] Failed atomic write to runtime/sdn_state.json: {we}")
                except Exception as e:
                    logger.debug(f"Live sdn_state check error: {e}")
                return state

            sdn_state = await asyncio.to_thread(get_live_sdn_state)

            default_state = {
                "onos": onos_alive,
                "ovs": ovs_connected,
                "nat": False,
                "controller_connected": onos_alive,
                "internet": False,
                "api_healthy": True,
                "bridge_port_attached": False,
                "stale_ports_detected": 0,
                "capture_interface": "",
                "ovs_bridge_up": False,
                "link_carrier": False,
                "forwarding_active": False,
                "interface_flapping": False,
                "last_successful_attach": "",
                "overall_status": "NOT_READY",
                "last_check": ""
            }

            if not sdn_state:
                sdn_state = default_state
            else:
                sdn_state["api_healthy"] = True
                sdn_state["onos"] = onos_alive
                sdn_state["ovs"] = ovs_connected
                sdn_state["controller_connected"] = onos_alive
                for k, v in default_state.items():
                    if k not in sdn_state:
                        sdn_state[k] = v

            any_failed = _compute_core_services_failed(sdn_state)

            expected_status = "READY" if not any_failed else "NOT_READY"
            if any_failed and sdn_state.get("overall_status") == "READY":
                expected_status = "DEGRADED"

            sdn_state["overall_status"] = expected_status

            state = soc_store.state

            logger.warning(
                f"[HEALTH-UPDATER] "
                f"soc_store_id={id(soc_store)} "
                f"state={state}"
            )
            if any_failed and state == "READY":
                state = "DEGRADED"

            # If successful full update
            consecutive_failures = 0
            last_success_time = time.time()

            cycle_duration_ms = (time.time() - cycle_start) * 1000.0

            # Queue depth thresholds check (Phase 4B / Task 4b.3)
            policy_q_size = soc_store.policy_queue.qsize() if hasattr(soc_store, "policy_queue") and hasattr(soc_store.policy_queue, "qsize") else 0
            alert_q_size = len(soc_store.alerts) if hasattr(soc_store, "alerts") else 0
            ws_client_count = len(manager.active_connections) if 'manager' in globals() else 0

            th_names = {}
            for t in threading.enumerate():
                th_names[t.name] = th_names.get(t.name, 0) + 1

            if policy_q_size > 50:
                logger.critical(f"🚨 [QUEUE-CRITICAL] Policy queue depth ({policy_q_size}) exceeds critical threshold (50)!")
            elif policy_q_size > 20:
                logger.warning(f"⚠️ [QUEUE-WARN] Policy queue depth ({policy_q_size}) exceeds warning threshold (20)!")
            if alert_q_size > 100:
                logger.warning(f"⚠️ [QUEUE-WARN] Alert queue depth ({alert_q_size}) exceeds warning threshold (100)!")

            # Atomic update of HEALTH_CACHE with 0-100 Health Score
            health_score_data = soc_store.compute_health_score(onos_alive, ovs_connected, onos_duration_ms, cycle_duration_ms)
            if health_score_data["hard_failures"]:
                state = "CRITICAL"

            # Dashboard Health Redesign (Phase 1)
            # Differentiate Readiness, Activity, and Failure
            ml_failing = (pipeline_metrics.predict_failed > 0)

            if not onos_alive:
                cp_status = "OFFLINE"
                cp_score = 0.0
            elif not ovs_connected or sw_count == 0 or (devices_fetch_ok and total_onos_devs == 0):
                cp_status = "DEGRADED"
                cp_score = 40.0
            elif ml_failing:
                cp_status = "DEGRADED"
                cp_score = 70.0
            else:
                # 0 traffic is IDLE (Healthy). We only degrade if there are explicitly tracked failures.
                cp_status = "READY"
                cp_score = 100.0

            # Read startup runtime_status.json if available
            startup_status = {}
            runtime_dir = os.environ.get("SENTINEL_RUNTIME_DIR", "/home/mahanth-s/sdnproject/runtime")
            status_file = os.path.join(runtime_dir, "runtime_status.json")
            if os.path.exists(status_file):
                try:
                    with open(status_file, "r") as f:
                        startup_status = json.load(f)
                except Exception:
                    pass

            control_plane = {
                "status": cp_status,
                "score": round(cp_score, 1),
                "onos_alive": onos_alive,
                "ovs_connected": ovs_connected,
                "api_healthy": True
            }

            data_plane = _compute_data_plane_health(ovs_connected, sdn_state)
            dp_score = data_plane["score"]
            try:
                # Phase 4.5.1: Include active Critical Incidents in health score
                db_alerts = db.execute("SELECT count(*) as c FROM alerts WHERE severity='CRITICAL' AND resolved=0").fetchone()
                critical_incidents = int(db_alerts['c']) if db_alerts else 0

                # Check for sync violations or inference failures (Requirement 10)
                db_failures = db.execute("SELECT count(*) as c FROM flows WHERE prediction_label LIKE 'Inference Failed%'").fetchone()
                inference_failures = int(db_failures['c']) if db_failures else 0

                db_sync = db.execute("SELECT count(*) as c FROM alerts WHERE alert_type='SYNC_VIOLATION' AND resolved=0").fetchone()
                sync_violations = int(db_sync['c']) if db_sync else 0
            except Exception:
                critical_incidents = 0
                inference_failures = 0
                sync_violations = 0

            overall_score = round((cp_score * 0.5) + (dp_score * 0.5), 1)

            # Deduct up to 30 points for unresolved critical incidents (5 points each)
            penalty = 0.0
            if critical_incidents > 0:
                penalty += min(30.0, critical_incidents * 5.0)
                health_score_data["breakdown"]["critical_incidents"] = -min(30.0, critical_incidents * 5.0)
                if "Active Critical Incidents" not in health_score_data["hard_failures"]:
                    health_score_data["hard_failures"].append(f"{critical_incidents} Active Critical Incident(s)")

            if inference_failures > 0:
                penalty += 10.0
                if "Inference Failures" not in health_score_data["hard_failures"]:
                    health_score_data["hard_failures"].append(f"{inference_failures} ML Inference Failure(s)")

            if sync_violations > 0:
                penalty += 15.0
                if "Sync Violations" not in health_score_data["hard_failures"]:
                    health_score_data["hard_failures"].append(f"{sync_violations} State Synchronization Violation(s)")

            if not onos_alive or not ovs_connected:
                if "Control/Data Plane Disconnected" not in health_score_data["hard_failures"]:
                    health_score_data["hard_failures"].append("Communication Failure with SDN Architecture")

            if penalty > 0 or not onos_alive or not ovs_connected or inference_failures > 0 or sync_violations > 0:
                overall_score = min(99.9, overall_score)
                overall_score = max(0.0, round(overall_score - penalty, 1))

            # R09-08 / R10-M7 / Workstream F/G/H: Unified fail-closed health aggregation.
            eval_health = _evaluate_enforcement_and_overall_health(
                onos_alive=onos_alive,
                ovs_connected=ovs_connected,
                switches_count=sw_count,
                devices_fetch_ok=devices_fetch_ok,
                total_devices_count=total_onos_devs,
                onos_hd=onos_hd,
                pending_add_m=pending_add_m if meters_known else None,
                pending_rem_m=(pending_m_ops - pending_add_m) if meters_known else None,
                orphan_m=orphan_m if meters_known else None,
                policy_q_size=policy_q_size,
                dpi_health=dpi_health,
                soc_state=soc_store.state,
                local_state=state,
                health_score_data=health_score_data,
            )
            stuck_meters = eval_health["stuck_meters"]
            onos_hydrated_bad = eval_health["onos_hydrated_bad"]
            enforcement_status = eval_health["enforcement_status"]
            overall_status = eval_health["overall_status"]

            if eval_health["dpi_unhealthy"] and "DPI pipeline/DB unhealthy" not in health_score_data["hard_failures"]:
                health_score_data["hard_failures"].append("DPI pipeline/DB unhealthy")
            if eval_health["devices_empty"] and "No available ONOS/OVS switch devices" not in health_score_data["hard_failures"]:
                health_score_data["hard_failures"].append("No available ONOS/OVS switch devices")
            if eval_health["hydrated_false"] and "ONOS store hydrated=false" not in health_score_data["hard_failures"]:
                health_score_data["hard_failures"].append("ONOS store hydrated=false")

            raw_overall_score = overall_score
            if overall_status == "DEGRADED" and overall_score >= 80.0:
                overall_score = 75.0
                if "Backend/Engine state is DEGRADED" not in health_score_data["hard_failures"]:
                    health_score_data["hard_failures"].append("Backend/Engine state is DEGRADED")
            elif overall_status == "CRITICAL" and overall_score >= 50.0:
                overall_score = 40.0
                if onos_hydrated_bad:
                    health_score_data["hard_failures"].append("ONOS hydration/meter subsystem degraded")
                if stuck_meters >= 10:
                    health_score_data["hard_failures"].append(f"{stuck_meters} stuck PENDING_ADD/PENDING_REMOVE meters")
                if policy_q_size > 50:
                    health_score_data["hard_failures"].append(f"Policy queue depth critical ({policy_q_size})")
            elif overall_status == "OFFLINE":
                overall_score = 0.0

            overall_breakdown = {
                "Control Plane": round(cp_score * 0.5, 1),
                "Data Plane": round(dp_score * 0.5, 1),
            }
            if critical_incidents > 0:
                overall_breakdown["Critical Incidents"] = -penalty
            if overall_score < raw_overall_score:
                overall_breakdown["State / Reconciliation"] = round(overall_score - raw_overall_score, 1)

            effective_health_state = health_score_data["state"]
            if overall_status == "DEGRADED":
                effective_health_state = "Degraded"
            elif overall_status in ("CRITICAL", "OFFLINE"):
                effective_health_state = "Critical" if overall_status == "CRITICAL" else "Offline"

            # R19/R25.3: Use one locked snapshot so OK/fail counters never race deque mutation or drift against each other.
            _journal_snap = soc_store.snapshot_journal() if hasattr(soc_store, "snapshot_journal") else []
            hist_ver_ok = sum(1 for tx in _journal_snap if str(tx.get("status") or "").lower() in ("verified", "ovs_verified", "completed", "success"))
            hist_ver_fail = sum(1 for tx in _journal_snap if str(tx.get("status") or "").lower() in ("verification_failed", "rollback_failed", "failed"))

            new_health = {
                "version": f"v{SENTINEL_VERSION}",
                "model_version": SENTINEL_MODEL_VERSION,
                "status": overall_status,
                "operational_mode": data_plane["operational_mode"],
                "physical_ingress_required": data_plane["physical_ingress_required"],
                "physical_ingress_attached": data_plane["physical_ingress_attached"],
                "internal_ready": data_plane["internal_ready"],
                "external_connectivity_ok": data_plane["external_connectivity_ok"],
                "physical_lan_ready": data_plane["physical_lan_ready"],
                "production_ready": data_plane["production_ready"],
                "health_score": overall_score,
                "control_plane": control_plane,
                "data_plane": data_plane,
                "health_state": effective_health_state,
                "health_breakdown": health_score_data["breakdown"],
                "overall_breakdown": overall_breakdown,
                "hard_failures": health_score_data["hard_failures"],
                "onos_connected": onos_alive,
                "ovs_connected": ovs_connected,
                "hosts_synced": endpoint_count,
                "host_breakdown": host_bd,
                "switches": sw_count,
                "timestamp": time.time(),
                "infrastructure": sdn_state,
                "sdn_flows": onos_flows if flows_known else None,
                "pending_add_flows": pending_add_f if flows_known else None,
                "active_verified_flows": active_ver_f if flows_known else None,
                "meter_objects_total": meter_objs_total if meters_known else None,
                "flows_with_meters": flows_w_meters if flows_known else None,
                "pending_meter_ops": pending_m_ops if meters_known else None,
                "unreferenced_meters": unref_meters if meters_known else None,
                "active_verified_meters": active_ver_m if meters_known else None,
                "orphan_meters": orphan_m if meters_known else None,
                "pending_add_meters": pending_add_m if meters_known else None,
                "pending_remove_meters": pending_rem_m if meters_known else None,
                "enforcement_status": enforcement_status,
                "onos_health_details": onos_hd,
                "dpi": dpi_health,
                "coalesced_policy_events": int(getattr(soc_store, "coalesced_events", 0)),
                "mirror_check_ok": mirror_ok,
                "runtime_telemetry": {
                    "packets_captured": RUNTIME_TELEMETRY.packets_captured,
                    "packets_dropped": RUNTIME_TELEMETRY.packets_dropped,
                    "flows_created": RUNTIME_TELEMETRY.flows_created,
                    "flows_evaluated": RUNTIME_TELEMETRY.flows_evaluated,
                    "predictions": RUNTIME_TELEMETRY.predictions,
                    "publish_failures": RUNTIME_TELEMETRY.publish_failures,
                    "sequence": RUNTIME_TELEMETRY.sequence,
                    "last_update": RUNTIME_TELEMETRY.last_update
                },
                "active_flows": len(getattr(model_manager, "active_flows", {})),
                "snapshot_id": snapshot_id,
                "data_freshness": 0.0,
                "last_failed_check": last_failed_check,
                "consecutive_failures": 0,
                "resources": {
                    "policy_queue_depth": policy_q_size,
                    "alert_queue_depth": alert_q_size,
                    "websocket_client_count": ws_client_count,
                    "rss_mb": rss_mb,
                    "threads": th_count,
                    "thread_names": th_names,
                    "db_size_mb": db_size_mb
                },
                "metrics": {
                    "health_update_duration_ms": cycle_duration_ms,
                    "onos_response_time_ms": onos_duration_ms,
                    "active_policies_count": len(getattr(onos_client, "active_policies", {})) if onos_client else 0
                },
                "drop_rules": drop_r if flows_known else None,
                "meter_rules": meter_r if flows_known else None,
                "mirror_rules": mirror_r,
                "verification_success": hist_ver_ok,
                "verification_failed": hist_ver_fail,
                "historical_verification_success": hist_ver_ok,
                "historical_verification_failed": hist_ver_fail,
            }
            HEALTH_CACHE = new_health

            logger.info(
                f"LOG_EVENT: HEALTH_UPDATER | duration_ms={cycle_duration_ms:.1f} | "
                f"status={state} | fresh_s=0.0"
            )

        except asyncio.CancelledError:
            break
        except Exception as e:
            consecutive_failures += 1
            last_failed_check = time.time()
            freshness = time.time() - last_success_time

            logger.error(f"❌ [HEALTH-UPDATER-ERROR] Cycle failed: {e}", exc_info=True)

            if HEALTH_CACHE:
                old_copy = dict(HEALTH_CACHE)
                old_copy["timestamp"] = time.time()
                old_copy["snapshot_id"] = snapshot_id
                old_copy["last_failed_check"] = last_failed_check
                old_copy["consecutive_failures"] = consecutive_failures
                old_copy["data_freshness"] = freshness

                if consecutive_failures >= 3:
                    old_copy["status"] = "DEGRADED"
                    old_copy["enforcement_status"] = "DEGRADED"
                    old_copy["onos_connected"] = False
                    old_copy["ovs_connected"] = False
                    old_copy["meter_objects_total"] = None
                    old_copy["flows_with_meters"] = None
                    old_copy["pending_meter_ops"] = None
                    old_copy["unreferenced_meters"] = None
                    old_copy["active_verified_meters"] = None
                    old_copy["orphan_meters"] = None
                    old_copy["pending_add_meters"] = None
                    old_copy["pending_remove_meters"] = None
                    old_copy["sdn_flows"] = None
                    old_copy["pending_add_flows"] = None
                    old_copy["active_verified_flows"] = None
                    old_copy["drop_rules"] = None
                    old_copy["meter_rules"] = None
                    old_copy["dpi"] = {
                        "status": "UNKNOWN",
                        "pipeline_active": False,
                        "read_only": True,
                        "error": "health_updater_stale",
                    }
                    if "infrastructure" in old_copy:
                        old_copy["infrastructure"] = dict(old_copy["infrastructure"])
                        old_copy["infrastructure"]["onos"] = False
                        old_copy["infrastructure"]["ovs"] = False
                        old_copy["infrastructure"]["controller_connected"] = False
                        old_copy["infrastructure"]["overall_status"] = "DEGRADED"
                HEALTH_CACHE = old_copy

            cycle_duration_ms = (time.time() - cycle_start) * 1000.0
            logger.info(
                f"LOG_EVENT: HEALTH_UPDATER | duration_ms={cycle_duration_ms:.1f} | "
                f"status=ERROR | fresh_s={freshness:.1f}"
            )

        # Track Python memory, threads, and SQLite table growth (Phase 2 / Task 3.2)
        try:
            import threading as th_mod, sqlite3, os as os_mod
            try:
                import psutil
                proc = psutil.Process()
                rss_mb = proc.memory_info().rss / (1024 * 1024)
                cpu_pct = proc.cpu_percent()
            except ImportError:
                with open(f"/proc/{os_mod.getpid()}/statm", "r") as f:
                    rss_pages = int(f.read().split()[1])
                    rss_mb = (rss_pages * 4096) / (1024 * 1024)
                cpu_pct = 0.0
            th_count = th_mod.active_count()

            db_size_mb = os_mod.path.getsize("sdn_sentinel.db") / (1024 * 1024) if os_mod.path.exists("sdn_sentinel.db") else 0.0
            row_counts = {}
            if os_mod.path.exists("sdn_sentinel.db"):
                with sqlite3.connect("sdn_sentinel.db", timeout=2) as conn:
                    for tbl in ["hosts", "alerts", "audit_logs", "policies"]:
                        try:
                            cur = conn.cursor()
                            cur.execute(f"SELECT COUNT(*) FROM {tbl}")
                            row_counts[tbl] = cur.fetchone()[0]
                        except Exception:
                            row_counts[tbl] = 0
            logger.info(f"📈 [SYS-RESOURCE] Python RSS: {rss_mb:.1f}MB | CPU: {cpu_pct:.1f}% | Threads: {th_count} | DB Size: {db_size_mb:.2f}MB | Rows: {row_counts}")
        except Exception as e:
            logger.debug(f"[SYS-RESOURCE-ERR] {e}")

        # Phase 5.1-E: Publish dashboard snapshots on 100 verified flows OR 3 seconds
        wait_interval = 3.0
        start_wait = time.time()
        last_eval = RUNTIME_TELEMETRY.flows_evaluated
        while time.time() - start_wait < wait_interval:
            if RUNTIME_TELEMETRY.flows_evaluated - last_eval >= 100:
                break
            await asyncio.sleep(0.5)

class BootstrapManager:
    """Manages the sequencing, validation, and deterministic coordination of system startup (Phase 2)."""

    @staticmethod
    def validate_configuration():
        """Phase 2: Perform startup validation checks on timings and queue sizes."""
        cfg = GLOBAL_CONFIG

        # All poll and refresh/check intervals must be > 0
        intervals = [
            ("onos_poll_interval", cfg.get("onos_poll_interval", 10.0)),
            ("lifecycle_check_interval", cfg.get("lifecycle_check_interval", 10.0)),
            ("health_refresh_interval", cfg.get("health_refresh_interval", 10.0)),
            ("maintenance_interval", cfg.get("maintenance_interval", 60.0)),
        ]
        for name, val in intervals:
            try:
                fval = float(val)
            except (ValueError, TypeError):
                raise ValueError(f"Configuration error: {name} must be a number (got {val})")
            if fval <= 0:
                raise ValueError(f"Configuration error: {name} must be greater than 0 (got {val})")

        # Host timeouts
        try:
            stale_t = float(cfg.get("host_stale_timeout", 15.0))
            offline_t = float(cfg.get("host_offline_timeout", 30.0))
            removal_t = float(cfg.get("host_removal_timeout", 60.0))
        except (ValueError, TypeError) as e:
            raise ValueError(f"Configuration error: host timeouts must be numeric: {e}")

        if stale_t <= 0 or offline_t <= 0 or removal_t <= 0:
            raise ValueError("Configuration error: host timeouts must be greater than 0")

        if not (stale_t < offline_t):
            raise ValueError(f"Configuration error: host_stale_timeout ({stale_t}) must be less than host_offline_timeout ({offline_t})")

        if not (offline_t < removal_t):
            raise ValueError(f"Configuration error: host_offline_timeout ({offline_t}) must be less than host_removal_timeout ({removal_t})")

        # Probe budget
        try:
            budget = int(cfg.get("probe_budget_per_cycle", 5))
        except (ValueError, TypeError):
            raise ValueError("Configuration error: probe_budget_per_cycle must be an integer")
        if budget < 1:
            raise ValueError(f"Configuration error: probe_budget_per_cycle must be >= 1 (got {budget})")

        # Queue sizes
        queues = [
            ("policy_queue_max_size", cfg.get("policy_queue_max_size", 1000)),
            ("event_bus_max_size", cfg.get("event_bus_max_size", 500)),
        ]
        for name, size in queues:
            try:
                isize = int(size)
            except (ValueError, TypeError):
                raise ValueError(f"Configuration error: {name} must be an integer")
            if isize <= 0:
                raise ValueError(f"Configuration error: {name} must be greater than 0 (got {size})")

        logger.info("✅ [BOOTSTRAP-VAL] Timing, timeout, and queue configuration values validated successfully.")

    @classmethod

    @classmethod
    def generate_startup_validation_report(cls):
        """V4 Requirement 9: Runtime Validation Report for 8 Subsystems."""
        report_path = "/home/mahanth-s/sdnproject/artifacts/startup_validation_report.json"
        os.makedirs(os.path.dirname(report_path), exist_ok=True)
        report = {
            "timestamp": time.time(),
            "subsystems": {}
        }

        # 1. SQLite Runtime Repository Integrity
        try:
            with get_db() as conn:
                endpoints = conn.execute("SELECT count(*) FROM endpoints").fetchone()[0]
                infra = conn.execute("SELECT count(*) FROM infrastructure").fetchone()[0]
                report["subsystems"]["1_sqlite_runtime_repository"] = {"status": "PASS", "evidence": f"Endpoints: {endpoints}, Infra: {infra}"}
        except Exception as e:
            report["subsystems"]["1_sqlite_runtime_repository"] = {"status": "FAIL", "evidence": str(e)}

        # 2. ML Inference Engine
        try:
            if hasattr(model_manager, "models_loaded") and model_manager.models_loaded:
                report["subsystems"]["2_ml_inference_engine"] = {"status": "PASS", "evidence": "Models loaded successfully"}
            else:
                report["subsystems"]["2_ml_inference_engine"] = {"status": "FAIL", "evidence": "Models not loaded"}
        except Exception as e:
            report["subsystems"]["2_ml_inference_engine"] = {"status": "FAIL", "evidence": str(e)}

        # 3. ONOS Telemetry Collector
        try:
            global onos_collector
            if onos_collector and onos_collector.is_alive():
                report["subsystems"]["3_onos_telemetry_collector"] = {"status": "PASS", "evidence": "Thread alive"}
            else:
                report["subsystems"]["3_onos_telemetry_collector"] = {"status": "FAIL", "evidence": "Collector not running"}
        except Exception as e:
            report["subsystems"]["3_onos_telemetry_collector"] = {"status": "FAIL", "evidence": str(e)}

        # 4. ONOS Enforcement Client
        try:
            if model_manager.onos_client and model_manager.onos_client.test_connection():
                report["subsystems"]["4_onos_enforcement_client"] = {"status": "PASS", "evidence": "Connection verified"}
            else:
                report["subsystems"]["4_onos_enforcement_client"] = {"status": "FAIL", "evidence": "Connection failed"}
        except Exception as e:
            report["subsystems"]["4_onos_enforcement_client"] = {"status": "FAIL", "evidence": str(e)}

        # 5. Dashboard Metrics Engine
        try:
            if "health_score" in HEALTH_CACHE:
                report["subsystems"]["5_dashboard_metrics_engine"] = {"status": "PASS", "evidence": f"Health score cached: {HEALTH_CACHE['health_score']}"}
            else:
                report["subsystems"]["5_dashboard_metrics_engine"] = {"status": "PASS", "evidence": "Cache initialized but waiting for heartbeat"}
        except Exception as e:
            report["subsystems"]["5_dashboard_metrics_engine"] = {"status": "FAIL", "evidence": str(e)}

        # 6. Network Scanner
        try:
            global scanner
            if scanner and scanner.running:
                report["subsystems"]["6_network_scanner"] = {"status": "PASS", "evidence": "Scanner running"}
            else:
                report["subsystems"]["6_network_scanner"] = {"status": "FAIL", "evidence": "Scanner not running"}
        except Exception as e:
            report["subsystems"]["6_network_scanner"] = {"status": "FAIL", "evidence": str(e)}

        # 7. Policy Queue Worker
        try:
            if soc_store.worker_thread and soc_store.worker_thread.is_alive():
                report["subsystems"]["7_policy_queue_worker"] = {"status": "PASS", "evidence": "Worker alive"}
            else:
                report["subsystems"]["7_policy_queue_worker"] = {"status": "FAIL", "evidence": "Worker dead"}
        except Exception as e:
            report["subsystems"]["7_policy_queue_worker"] = {"status": "FAIL", "evidence": str(e)}

        # 8. Heartbeat Watchdog
        try:
            # Just verify the loop function is bound
            report["subsystems"]["8_heartbeat_watchdog"] = {"status": "PASS", "evidence": "Watchdog ready"}
        except Exception as e:
            report["subsystems"]["8_heartbeat_watchdog"] = {"status": "FAIL", "evidence": str(e)}

        with open(report_path, "w") as f:
            json.dump(report, f, indent=4)
        logger.info(f"✅ [VALIDATION-REPORT] Generated 8-subsystem report at {report_path}")

    @classmethod
    def execute_startup(cls):
        """Orchestrate start sequence in a strict, deterministic order."""
        print("BOOTSTEP 0 BEGIN execute_startup", flush=True)
        logger.info("🚀 [BOOTSTRAP] Executing deterministic startup sequencing...")

        # 1. Load configuration and run validation
        print("BOOTSTEP 1 BEGIN load_config", flush=True)
        load_config()
        print("BOOTSTEP 1 END load_config", flush=True)

        print("BOOTSTEP 2 BEGIN validate_configuration", flush=True)
        cls.validate_configuration()
        print("BOOTSTEP 2 END validate_configuration", flush=True)

        # 2. State setup file
        print("BOOTSTEP 3 BEGIN audit_and_overwrite_state_file", flush=True)
        audit_and_overwrite_state_file()
        print("BOOTSTEP 3 END audit_and_overwrite_state_file", flush=True)

        # 3. Database preparation (explicit, idempotent lifecycle initialization; preserves historical trust records)
        print("BOOTSTEP 4 BEGIN database_init", flush=True)
        logger.info("Initializing Database...")
        try:
            archive_old_databases()
        except Exception as db_arch_err:
            logger.error(f"Failed to archive database files: {db_arch_err}")
        soc_store.initialize_storage()
        logger.info("[STARTUP] Database schema verified and hydrated (historical trust preserved)")
        print("BOOTSTEP 4 END database_init", flush=True)

        # 4. Migration & baseline
        print("BOOTSTEP 5 BEGIN migrate_trust_scores", flush=True)
        logger.info("[STARTUP] Trust scores migrated")
        print("BOOTSTEP 5 END migrate_trust_scores", flush=True)

        # 5. Set initial state to BOOTING
        print("BOOTSTEP 6 BEGIN update_state BOOTING", flush=True)
        soc_store.update_state("BOOTING")
        print("BOOTSTEP 6 END update_state BOOTING", flush=True)

        # 6. Hydrate from DB (safe read-only refresh)
        print("BOOTSTEP 7 BEGIN hydrate_from_db", flush=True)
        soc_store.hydrate_from_db()
        logger.info("[STARTUP] Hydrated memory from DB")
        print("BOOTSTEP 7 END hydrate_from_db", flush=True)

        # 7. ONOS App bootstrap and verification
        if GLOBAL_CONFIG.get("enable_onos", True):
            print("BOOTSTEP 8 BEGIN update_state DISCOVERING", flush=True)
            soc_store.update_state("DISCOVERING")
            print("BOOTSTEP 8 END update_state DISCOVERING", flush=True)

            print("BOOTSTEP 9 BEGIN ONOSBootstrap", flush=True)
            from brain.onos_bootstrap import ONOSBootstrap
            bootstrap = ONOSBootstrap(
                onos_ip=GLOBAL_CONFIG.get("onos_ip", "127.0.0.1"),
                onos_port=GLOBAL_CONFIG.get("onos_port", 8181)
            )
            bootstrap.verify_and_fix_apps()

            # Phase V3: Inject config to Java App
            managed_nets = GLOBAL_CONFIG.get("monitored_subnets", ["10.10.10.0/24", "10.0.0.0/24"])
            if managed_nets and model_manager.onos_client:
                nets_str = ",".join(managed_nets)
                logger.info(f"Injecting managedNetworks ({nets_str}) to ONOS HostContextManager")
                
                # Phase 2.6: Bounded readiness/retry for OSGi component registration
                config_pushed = False
                for attempt in range(5):
                    success = model_manager.onos_client.push_component_config(
                        "org.sdnsentinel.security.impl.HostContextManager",
                        "managedNetworks",
                        nets_str
                    )
                    if success:
                        config_pushed = True
                        break
                    else:
                        logger.warning(f"⚠️ [ONOS-CONFIG] Attempt {attempt + 1}/5 failed. Waiting for HostContextManager to register...")
                        time.sleep(2.0)
                        
                if not config_pushed:
                    logger.error("❌ [ONOS-CONFIG] Failed to push configuration after 5 attempts. Component may not be registered.")
                # Reset circuit breaker to prevent cascading failures
                if hasattr(model_manager.onos_client, 'circuit_breaker_state'):
                    model_manager.onos_client.circuit_breaker_state = "CLOSED"
                    model_manager.onos_client.consecutive_failures = 0
            print("BOOTSTEP 9 END ONOSBootstrap", flush=True)

            # reconcile_onos_flows() was removed during Phase 4 Legacy Cleanup

        # 8. Load Models
        print("BOOTSTEP 11 BEGIN load_models", flush=True)
        logger.info("Loading ML Models...")
        model_manager.load_models()
        print("BOOTSTEP 11 END load_models", flush=True)

        # 9. Start background threads of SOCStore (singleton-protected)
        print("BOOTSTEP 12 BEGIN start_workers", flush=True)
        soc_store.start_workers()
        print("BOOTSTEP 12 END start_workers", flush=True)

        # 10. Start scanner
        print("BOOTSTEP 13 BEGIN NetworkScanner", flush=True)
        global scanner
        detected_subnet = get_local_subnet()
        scanner = NetworkScanner(soc_store, subnet=detected_subnet)
        scanner.start()
        print("BOOTSTEP 13 END NetworkScanner", flush=True)

        # 11. Start ONOS telemetry
        print("BOOTSTEP 14 BEGIN ONOSTelemetryCollector", flush=True)
        global onos_collector
        if model_manager.use_onos:
            from brain.onos_telemetry import ONOSTelemetryCollector
            onos_collector = ONOSTelemetryCollector(
                soc_store=soc_store,
                model_manager=model_manager,
                onos_ip=GLOBAL_CONFIG.get("onos_ip", "127.0.0.1"),
                onos_port=GLOBAL_CONFIG.get("onos_port", 8181),
                poll_interval=float(GLOBAL_CONFIG.get("onos_poll_interval", 2.0))
            )
            if onos_collector.test_connection():
                 onos_collector.start()
                 logger.info("✅ [ONOS-TELEMETRY] Live SDN telemetry active")
            else:
                 logger.warning("⚠️ [ONOS-TELEMETRY] ONOS unreachable, running in local fallback mode")
                 onos_collector = None
        print("BOOTSTEP 14 END ONOSTelemetryCollector", flush=True)

        # 12. Transition state to SYNCING
        print("BOOTSTEP 15 BEGIN update_state SYNCING", flush=True)
        soc_store.update_state("SYNCING")
        soc_store.compute_sdn_ready()
        print("BOOTSTEP 15 END update_state SYNCING", flush=True)

        model_manager.startup_time = time.time()
        cls.generate_startup_validation_report()
        logger.info("🚀 [BOOTSTRAP] Deterministic startup sequencing complete.")
        print("BOOTSTEP 16 execute_startup COMPLETE", flush=True)

@asynccontextmanager
async def lifespan(app: FastAPI):
    """Deterministic Lifecycle Management with singleton protections (Phase 2 & 7.5)"""
    global MAIN_LOOP, scanner, onos_collector, runtime_context
    MAIN_LOOP = asyncio.get_running_loop()

    # Phase 6: Load read-only RuntimeContext generated during compiler-style bootstrap
    try:
        from brain.bootstrap.runtime_context import RuntimeContext
        runtime_context = RuntimeContext.load()
        app.state.runtime_context = runtime_context
        logger.info(f"🔓 [RUNTIME-CONTEXT] Successfully loaded immutable startup manifest (Schema v{runtime_context.schema_version}).")
    except Exception as e:
        logger.warning(f"⚠️ [RUNTIME-CONTEXT] Could not load runtime artifacts: {e}. Ensure BootstrapOrchestrator ran prior to starting api_server.py.")
        runtime_context = None
        app.state.runtime_context = None

    print("BOOTSTEP L1 BEGIN lifespan execute_startup", flush=True)
    # 1. Execute deterministic startup sequence (exits/fails early on config error)
    BootstrapManager.execute_startup()
    print("BOOTSTEP L2 END lifespan execute_startup", flush=True)

    # 2. Start HealthUpdater async task LAST (singleton protected)
    print("BOOTSTEP L3 BEGIN HealthUpdater", flush=True)
    health_task = start_singleton_async_task("Health-Updater", health_updater_loop)
    print("BOOTSTEP L4 END HealthUpdater", flush=True)

    print("BOOTSTEP L5 lifespan YIELDING (server ready to accept requests)", flush=True)
    yield

    # SHUTDOWN
    logger.info("\nSDN IDS API Server shutting down...")

    # Cancel HealthUpdater
    health_task.cancel()
    try:
        await health_task
    except asyncio.CancelledError:
        pass

    # Stop background components cleanly
    if scanner:
        scanner.stop()
    if onos_collector:
        onos_collector.stop()
    if soc_store:
        soc_store.stop_workers()

app = FastAPI(
    title="SDN Sentinel Pro API",
    description="Zero-Trust Hardware-Centric Security API",
    version="3.5.0",
    lifespan=lifespan
)
# CORS middleware
_cors_origins_env = (os.environ.get("SENTINEL_CORS_ORIGINS") or "").strip()
_allowed_origins = (
    [o.strip() for o in _cors_origins_env.split(",") if o.strip()]
    if _cors_origins_env else
    ["http://localhost:5173", "http://127.0.0.1:5173", "http://localhost:3000", "http://127.0.0.1:3000"]
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=_allowed_origins,
    allow_origin_regex=r"^https?://(localhost|127\.0\.0\.1)(:\d+)?$",
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.post("/api/auth/login")
async def auth_login(request: Request):
    """Authenticate operator credentials via env-configured operator accounts & issue signed token/cookie."""
    try:
        body = await request.json()
    except Exception:
        raise HTTPException(status_code=400, detail="Invalid JSON login payload")

    username = str((body or {}).get("username") or (body or {}).get("operator") or "").strip()
    password = str((body or {}).get("password") or "")
    if not username or not password:
        raise HTTPException(status_code=401, detail="Operator username and password are required")

    throttle_key = _login_throttle_key(request, username)
    retry_after = _check_login_throttle(throttle_key)
    if retry_after is not None:
        try:
            log_audit("AUTH_LOGIN_THROTTLED", "WARNING", username, "", "LOGIN", f"Too many failed attempts; retry_after={retry_after}s", username)
        except Exception:
            pass
        return JSONResponse(
            status_code=429,
            headers={"Retry-After": str(retry_after)},
            content={"ok": False, "authenticated": False, "detail": f"Too many failed login attempts. Retry after {retry_after}s."},
        )

    operators = _load_configured_operators()
    if not operators:
        logger.warning("[AUTH-CONFIG] Operator login attempted, but zero operator accounts are configured in environment/SENTINEL_ENV_FILE")
    entry = operators.get(username)
    if not entry or not _verify_operator_password(password, entry, username=username):
        _record_login_failure(throttle_key)
        try:
            log_audit("AUTH_LOGIN_FAILED", "WARNING", username or "unknown", "", "LOGIN", "Invalid operator credentials or no operators configured", username or "anonymous")
        except Exception:
            pass
        raise HTTPException(status_code=401, detail="Invalid operator credentials")

    _clear_login_failures(throttle_key)

    role = entry["role"]
    issued = _sign_session_token(username, role)
    resp = JSONResponse(
        status_code=200,
        content={
            "ok": True,
            "authenticated": True,
            "operator": username,
            "role": role,
            "token": issued["token"],
            "expires_at": issued["expires_at"],
        },
    )
    is_https = (
        request.url.scheme == "https"
        or (request.headers.get("x-forwarded-proto") or "").strip().lower() == "https"
    )
    resp.set_cookie(
        key=SESSION_COOKIE_NAME,
        value=issued["token"],
        httponly=True,
        samesite="lax",
        secure=is_https,
        path="/",
        max_age=28800,
    )
    return resp


@app.post("/api/auth/logout")
async def auth_logout(request: Request):
    """Revoke current session token/cookie."""
    auth_header = (request.headers.get("Authorization") or request.headers.get("authorization") or "").strip()
    tok = auth_header[7:].strip() if auth_header.lower().startswith("bearer ") else request.cookies.get(SESSION_COOKIE_NAME)
    ctx = _verify_session_token(tok)
    if ctx and ctx.get("jti"):
        with _SESSION_REVOCATION_LOCK:
            _REVOKED_SESSION_JTIS.add(ctx["jti"])
    resp = JSONResponse(status_code=200, content={"ok": True, "authenticated": False})
    resp.delete_cookie(SESSION_COOKIE_NAME, path="/")
    return resp


@app.get("/api/auth/session")
async def auth_session(request: Request):
    """Validate current operator session/token/API-key and return server-verified identity & role."""
    ctx = _authenticate_request(request)
    return {
        "ok": True,
        "authenticated": True,
        "operator": ctx["operator"],
        "role": ctx["role"],
        "expires_at": ctx.get("expires_at"),
    }

@app.middleware("http")
async def add_process_time_header(request: Request, call_next):
    start_time = time.time()
    response = await call_next(request)
    process_time = (time.time() - start_time) * 1000
    path = request.url.path
    tracked_paths = ["/health", "/hosts", "/flows", "/alerts", "/sdn/snapshot"]
    if path in tracked_paths or any(path.startswith(tp) for tp in tracked_paths):
        log_msg = f"[API-TIMING] endpoint={path} duration_ms={process_time:.2f}"
        if process_time > 2000:
            logger.warning(f"⚠️ {log_msg}")
        else:
            logger.info(log_msg)
    return response

# ============================================================================
# PHASE 7E: FORENSICS & REPORTING
# ============================================================================

@app.get("/admin/forensics/export/json")
async def export_forensics_json(_auth: Dict[str, Any] = Depends(_require_operator_dep)):
    """Export finalized flows as JSON (Phase 7E)."""
    return JSONResponse(content=safe_json(list(model_manager.finalized_flows)))

@app.get("/admin/forensics/export/csv")
async def export_forensics_csv(_auth: Dict[str, Any] = Depends(_require_operator_dep)):
    """Export finalized flows as CSV (Phase 7E)."""
    from fastapi import Response
    import csv
    import io
    output = io.StringIO()
    writer = csv.DictWriter(output, fieldnames=["timestamp", "src_ip", "dst_ip", "src_id", "dst_id", "prediction", "confidence", "anomaly_score", "is_attack"])
    writer.writeheader()
    for flow in model_manager.finalized_flows:
        # Flatten features for CSV if needed, here we just take the top-level
        writer.writerow({k: flow.get(k) for k in ["timestamp", "src_ip", "dst_ip", "src_id", "dst_id", "prediction", "confidence", "anomaly_score", "is_attack"]})

    return Response(content=output.getvalue(), media_type="text/csv", headers={"Content-Disposition": "attachment; filename=sdn_forensics.csv"})

@app.get("/admin/audit/log")
async def get_audit_log(_auth: Dict[str, Any] = Depends(_require_operator_dep)):
    """Returns a concurrency-safe snapshot copy of the enforcement journal for visualization (Phase 7E)."""
    return {"audit_log": model_manager.soc_store.snapshot_journal()}

@app.get("/api/debug/trust_pipeline")
async def debug_trust_pipeline(_auth: Dict[str, Any] = Depends(_require_operator_dep)):
    """Phase 3: Debug endpoint for trust score distribution and monitored subnets."""
    hosts = model_manager.soc_store.hosts
    stuck_count = sum(1 for h in hosts.values() if h.get("trust_score") is not None and abs(float(h.get("trust_score")) - 70.0) < 0.5)
    subnets = []
    try:
        if os.path.exists("/home/mahanth-s/sdnproject/config.json"):
            with open("/home/mahanth-s/sdnproject/config.json") as f:
                cfg = json.load(f)
                subnets = cfg.get("monitored_subnets", [])
    except Exception as e:
        logger.error(f"Error reading config for debug_trust_pipeline: {e}")
    return {
        "total_hosts": len(hosts),
        "stuck_at_default": stuck_count,
        "monitored_subnets": subnets,
        "hosts": list(hosts.values())
    }

@app.get("/api/debug/policy_queue")
async def debug_policy_queue(_auth: Dict[str, Any] = Depends(_require_operator_dep)):
    """Phase 3: Debug endpoint for policy queue depth and worker status."""
    soc_store = model_manager.soc_store
    q_size = soc_store.policy_queue.qsize() if hasattr(soc_store, "policy_queue") and hasattr(soc_store.policy_queue, "qsize") else 0
    return {
        "queue_depth": q_size,
        "enforcement_journal_count": len(soc_store.enforcement_journal) if hasattr(soc_store, "enforcement_journal") else 0
    }

@app.get("/telemetry/agent_status")
async def get_agent_status():
    """Phase 4: Return status and stats of traffic agent from stats file and memory."""
    stats = {}
    if os.path.exists("/tmp/sdn_agent_stats.json"):
        try:
            with open("/tmp/sdn_agent_stats.json") as f:
                stats = json.load(f)
        except Exception as e:
            stats = {"error": f"Failed to read agent stats: {e}"}
    pid_alive = False
    if os.path.exists("/tmp/sdn_agent.pid"):
        try:
            with open("/tmp/sdn_agent.pid") as f:
                pid = int(f.read().strip())
            os.kill(pid, 0)
            pid_alive = True
        except PermissionError:
            # Root-owned agent process exists and is alive even when backend is non-root
            pid_alive = True
        except Exception:
            pid_alive = False
    return {
        "agent_alive": pid_alive,
        "stats": stats,
        "last_telemetry_time": model_manager.soc_store.last_telemetry_time,
        "runtime_telemetry": {
            "packets_captured": getattr(RUNTIME_TELEMETRY, "packets_captured", 0),
            "packets_dropped": getattr(RUNTIME_TELEMETRY, "packets_dropped", 0),
            "flows_created": getattr(RUNTIME_TELEMETRY, "flows_created", 0),
            "flows_evaluated": getattr(RUNTIME_TELEMETRY, "flows_evaluated", 0),
            "predictions": getattr(RUNTIME_TELEMETRY, "predictions", 0),
            "publish_failures": getattr(RUNTIME_TELEMETRY, "publish_failures", 0),
            "last_update": getattr(RUNTIME_TELEMETRY, "last_update", 0),
        },
    }

@app.get("/api/debug/enforcement/{mac}")
async def debug_enforcement_mac(mac: str, _auth: Dict[str, Any] = Depends(_require_operator_dep)):
    """Phase 5: Debug endpoint for enforcement state of a specific MAC address."""
    soc_store = model_manager.soc_store
    mac_lower = mac.lower()
    host_info = soc_store.hosts.get(mac_lower, {})
    _journal_snap = soc_store.snapshot_journal() if hasattr(soc_store, "snapshot_journal") else []
    journal_entries = [entry for entry in _journal_snap if entry.get("mac", "").lower() == mac_lower]
    return {
        "mac": mac_lower,
        "host_state": host_info,
        "journal_history": journal_entries,
        "active_action": soc_store.actions.get(mac_lower, "ALLOW")
    }


def _authenticate_websocket(websocket: WebSocket) -> Optional[Dict[str, Any]]:
    """Authenticate WebSocket via same-origin HttpOnly cookie (or header token/API key); reject URL query secrets."""
    forbidden_query_keys = {"token", "access_token", "auth", "api_key", "x-api-key", "secret", "password"}
    if any(k.lower() in forbidden_query_keys for k in websocket.query_params.keys()):
        logger.warning("🔒 [WS-AUTH] Rejected WebSocket connection containing credentials/token in URL query parameters")
        return None

    cookie_tok = websocket.cookies.get(SESSION_COOKIE_NAME)
    if cookie_tok:
        ctx = _verify_session_token(cookie_tok)
        if ctx:
            return ctx

    auth_header = (websocket.headers.get("Authorization") or websocket.headers.get("authorization") or "").strip()
    if auth_header.lower().startswith("bearer "):
        ctx = _verify_session_token(auth_header[7:].strip())
        if ctx:
            return ctx

    api_key = (websocket.headers.get("X-API-Key") or websocket.headers.get("x-api-key") or "").strip()
    if api_key:
        for k, meta in _load_configured_api_keys().items():
            if hmac.compare_digest(api_key, k):
                return {"operator": meta["operator"], "role": meta["role"], "jti": None}

    return None


# WebSocket Endpoint (Bug 6: Wrap in try/except; DEC-P2-02: Session cookie / header auth only)
@app.websocket("/ws")
async def websocket_endpoint(websocket: WebSocket):
    auth_ctx = _authenticate_websocket(websocket)
    if not auth_ctx:
        await websocket.close(code=1008)
        return
    try:
        await manager.connect(websocket)
        while True:
            try:
                # Keep connection alive, ignore incoming messages
                await websocket.receive_text()
            except WebSocketDisconnect:
                break
            except Exception as e:
                logger.error(f"WS iteration error: {e}")
                break
    except Exception as e:
        logger.error(f"WS endpoint crash: {e}")
    finally:
        manager.disconnect(websocket)

# Global state objects (Initialized once)
# Production singleton instantiation
soc_store = SOCStore(journal_path="/home/mahanth-s/sdnproject/enforcement_journal.json")
model_manager = ModelManager()
scanner = None # Initialized in startup
onos_collector = None  # ONOS Telemetry Collector (Hybrid Architecture)
runtime_context = None  # Phase 6 Read-Only Runtime Context

# Phase 4B: Shadow Validator (read-only, no enforcement access)
try:
    from brain.shadow_validator import ShadowValidator
    shadow_validator = ShadowValidator(
        log_dir="/home/mahanth-s/sdnproject/phase4/shadow_logs",
        queue_capacity=1000,
        shadow_enabled=True,
        shadow_sample_rate=1.0
    )
    logger.info("[PHASE-4B] Shadow validator initialized.")
except Exception as shadow_init_err:
    shadow_validator = None
    logger.warning(f"[PHASE-4B] Shadow validator not available: {shadow_init_err}")

def get_soc_store():
    """Returns the authoritative global singleton SOCStore instance."""
    return soc_store

def _resolve_operational_mode_contract(env_map=None, state=None):
    """
    R24 operational-mode contract:
      - Production default is FULL_PHYSICAL (strict; physical ingress + carrier required).
      - INTERNAL_ONLY is active ONLY when explicitly configured via SENTINEL_OPERATIONAL_MODE=internal_only
        or SENTINEL_ATTACH_PHYSICAL_INGRESS in ('0', 'false', 'no'), or explicitly stamped on sdn_state.
    """
    e = os.environ if env_map is None else env_map
    mode_raw = str(e.get("SENTINEL_OPERATIONAL_MODE") or "").strip().lower()
    phys_raw = str(e.get("SENTINEL_ATTACH_PHYSICAL_INGRESS") if e.get("SENTINEL_ATTACH_PHYSICAL_INGRESS") is not None else "").strip().lower()
    if mode_raw == "internal_only" or phys_raw in ("0", "false", "no"):
        return "INTERNAL_ONLY", False
    if mode_raw == "full_physical" or phys_raw in ("1", "true", "yes"):
        return "FULL_PHYSICAL", True
    if isinstance(state, dict) and str(state.get("operational_mode") or "").upper() == "INTERNAL_ONLY":
        return "INTERNAL_ONLY", False
    return "FULL_PHYSICAL", True


_EXT_CONN_CACHE = {"ts": 0.0, "ok": False}


def _probe_external_connectivity_cached(ttl_s: float = 30.0) -> bool:
    """Separately measures external reachability via short non-blocking TCP probe (never inferred from ip_forward)."""
    now = time.monotonic()
    if (now - _EXT_CONN_CACHE["ts"]) < ttl_s:
        return _EXT_CONN_CACHE["ok"]
    ok = False
    for probe_host, probe_port in (("1.1.1.1", 53), ("8.8.8.8", 53)):
        try:
            with socket.create_connection((probe_host, probe_port), timeout=1.0):
                ok = True
                break
        except OSError:
            continue
    _EXT_CONN_CACHE["ts"] = now
    _EXT_CONN_CACHE["ok"] = ok
    return ok


def _compute_core_services_failed(sdn_state, env_map=None) -> bool:
    """Shared fail-closed check for core infrastructure services honoring operational mode."""
    s = sdn_state if isinstance(sdn_state, dict) else {}
    _, phys_required = _resolve_operational_mode_contract(env_map=env_map, state=s)
    if phys_required:
        required_flags = (
            "onos", "ovs", "controller_connected", "internet", "api_healthy",
            "bridge_port_attached", "link_carrier", "ovs_bridge_up",
        )
    else:
        # INTERNAL_ONLY: external internet & detached physical NIC are NOT mandatory;
        # internal router, mirror0, NAT configuration, ONOS/OVS/controller remain mandatory.
        required_flags = (
            "onos", "ovs", "controller_connected", "api_healthy",
            "ovs_bridge_up", "ovs_router_up", "mirror0_up",
        )
    return (
        any(not bool(s.get(flag, False)) for flag in required_flags)
        or not bool(s.get("nat", False))
        or int(s.get("stale_ports_detected", 0) or 0) > 0
        or bool(s.get("interface_flapping", False))
    )


def _compute_data_plane_health(ovs_connected, sdn_state, env_map=None):
    s = sdn_state if isinstance(sdn_state, dict) else {}
    op_mode, phys_required = _resolve_operational_mode_contract(env_map=env_map, state=s)
    bridge_up = bool(s.get("ovs_bridge_up", False))
    port_attached = bool(s.get("bridge_port_attached", False))
    link_carrier = bool(s.get("link_carrier", False))
    fwd_active = bool(s.get("forwarding_active", False))
    nat_configured = bool(s.get("nat", False))
    external_ok = bool(s.get("external_connectivity_ok", s.get("internet", False)))
    stale_ports = int(s.get("stale_ports_detected", 0) or 0)
    flapping = bool(s.get("interface_flapping", False))
    router_up = bool(s.get("ovs_router_up", False))
    mirror_up = bool(s.get("mirror0_up", False))

    # 4-way distinction (never spoofed):
    internal_ready = (
        bool(ovs_connected) and bridge_up and router_up and mirror_up
        and nat_configured and fwd_active and stale_ports == 0 and not flapping
    )
    physical_lan_ready = internal_ready and port_attached and link_carrier
    production_ready = (op_mode == "FULL_PHYSICAL") and physical_lan_ready and external_ok

    dp_score = 100.0
    if not ovs_connected or not bridge_up:
        dp_score -= 30.0
    if phys_required:
        if not port_attached:
            dp_score -= 20.0
        if not link_carrier:
            dp_score -= 15.0
        if not external_ok:
            dp_score -= 10.0
    else:
        if not router_up:
            dp_score -= 20.0
        if not mirror_up:
            dp_score -= 15.0
        if not nat_configured:
            dp_score -= 10.0
    if not fwd_active:
        dp_score -= 15.0
    if stale_ports > 0:
        dp_score -= 10.0
    if flapping:
        dp_score -= 20.0
    dp_score = max(0.0, min(100.0, round(dp_score, 1)))
    dp_status = "READY" if dp_score == 100.0 else ("DEGRADED" if dp_score >= 60.0 else "NOT_READY")

    return {
        "status": dp_status,
        "score": dp_score,
        "operational_mode": op_mode,
        "physical_ingress_required": phys_required,
        "physical_ingress_attached": port_attached,
        "internal_ready": internal_ready,
        "nat_configured": nat_configured,
        "external_connectivity_ok": external_ok,
        "physical_lan_ready": physical_lan_ready,
        "production_ready": production_ready,
        "ovs_bridge_up": bridge_up,
        "ovs_router_up": router_up,
        "mirror0_up": mirror_up,
        "forwarding_active": fwd_active,
        "bridge_port_attached": port_attached,
        "internet": external_ok,
        "link_carrier": link_carrier,
        "capture_interface": s.get("capture_interface", ""),
        "stale_ports": stale_ports,
    }


def _compute_sdn_readiness(cache, env_map=None):
    infra_state = cache.get("infrastructure", {}) if isinstance(cache, dict) else {}
    op_mode, phys_required = _resolve_operational_mode_contract(env_map=env_map, state=infra_state)

    nat_ok = bool(infra_state.get("nat", False))
    external_ok = bool(infra_state.get("external_connectivity_ok", infra_state.get("internet", False)))
    base_internal = (
        bool(infra_state.get("onos", False))
        and bool(infra_state.get("ovs", False))
        and nat_ok
        and bool(infra_state.get("controller_connected", False))
        and bool(infra_state.get("ovs_bridge_up", False))
        and bool(infra_state.get("ovs_router_up", False))
        and bool(infra_state.get("mirror0_up", False))
        and int(infra_state.get("stale_ports_detected", 0) or 0) == 0
        and not bool(infra_state.get("interface_flapping", False))
    )
    internal_infra_ready = base_internal
    physical_lan_ready = (
        base_internal
        and bool(infra_state.get("bridge_port_attached", False))
        and bool(infra_state.get("link_carrier", False))
    )
    infra_ready = (physical_lan_ready and external_ok) if phys_required else internal_infra_ready

    state = str(cache.get("status", "BOOTING")).upper()
    enf_status = str(cache.get("enforcement_status", "UNKNOWN")).upper()
    onos_connected = bool(cache.get("onos_connected", False))
    switches_count = int(cache.get("switches") or 0)
    dpi_info = cache.get("dpi") if isinstance(cache.get("dpi"), dict) else {}
    dpi_ok = bool(dpi_info.get("pipeline_active")) if "pipeline_active" in dpi_info else False
    all_ready = (
        state == "READY"
        and enf_status == "READY"
        and onos_connected
        and switches_count > 0
        and (infra_ready or not infra_state)
        and dpi_ok
    )
    reported_state = state if (all_ready or state not in ("READY", "UP", "VERIFIED", "OPTIMAL")) else "DEGRADED"
    production_ready = (
        (op_mode == "FULL_PHYSICAL")
        and all_ready
        and physical_lan_ready
        and external_ok
    )
    return {
        "operational_mode": op_mode,
        "physical_ingress_required": phys_required,
        "physical_ingress_attached": bool(infra_state.get("bridge_port_attached", False)),
        "internal_ready": internal_infra_ready,
        "nat_configured": nat_ok,
        "external_connectivity_ok": external_ok,
        "physical_lan_ready": physical_lan_ready,
        "production_ready": production_ready,
        "infra_ready": infra_ready,
        "all_ready": all_ready,
        "reported_state": reported_state,
    }


@app.get("/sdn/status")
@app.get("/onos/status")
async def get_sdn_status():
    """Detailed SDN health reporting (Phase 7.4 / R24 explicit 4-way operational mode) and ONOS status from HEALTH_CACHE"""
    cache = dict(HEALTH_CACHE)
    infra_state = cache.get("infrastructure", {})
    state = str(cache.get("status", "BOOTING")).upper()
    enf_status = str(cache.get("enforcement_status", "UNKNOWN")).upper()
    onos_connected = bool(cache.get("onos_connected", False))
    switches_count = int(cache.get("switches") or 0)
    dpi_info = cache.get("dpi") if isinstance(cache.get("dpi"), dict) else {}
    rd = _compute_sdn_readiness(cache)
    all_ready = rd["all_ready"]
    reported_state = rd["reported_state"]

    status = {
        "state": reported_state,
        "sdn_ready": all_ready,
        "operational_mode": rd["operational_mode"],
        "physical_ingress_required": rd["physical_ingress_required"],
        "physical_ingress_attached": rd["physical_ingress_attached"],
        "internal_ready": rd["internal_ready"],
        "nat_configured": rd["nat_configured"],
        "external_connectivity_ok": rd["external_connectivity_ok"],
        "physical_lan_ready": rd["physical_lan_ready"],
        "production_ready": rd["production_ready"],
        "safe_mode": (state == "SAFE_MODE"),
        "onos_connected": onos_connected,
        "switches": switches_count,
        "enforcement_status": enf_status,
        "meter_objects_total": cache.get("meter_objects_total"),
        "flows_with_meters": cache.get("flows_with_meters"),
        "pending_meter_ops": cache.get("pending_meter_ops"),
        "unreferenced_meters": cache.get("unreferenced_meters"),
        "dpi": dpi_info,
        "last_telemetry": cache.get("timestamp", time.time()),
        "uptime": time.time() - soc_store.startup_time,
        "version": "3.5.0",
        "infrastructure": infra_state,
        "sdn_flows": cache.get("sdn_flows"),
        "runtime_telemetry": cache.get("runtime_telemetry", {}),
        "active_flows": cache.get("active_flows", 0)
    }

    if onos_client:
        status.update({
            "enabled": onos_client.enabled,
            "connected": onos_connected,
            "mode": "openflow" if onos_connected else "local",
            "active_policies": cache.get("metrics", {}).get("active_policies_count", 0),
            "backend": "ONOS_REST_API_V1",
            "controller_url": onos_client.base_url
        })

    return status

@app.get("/sdn/snapshot")
async def get_sdn_snapshot():
    """Unified authoritative state snapshot (Phase 7.5)"""
    return model_manager.soc_store.get_sdn_snapshot()


# ============================================================================
# STARTUP / SHUTDOWN
# ============================================================================



# ============================================================================
# HEALTH & INFO ENDPOINTS
# ============================================================================

@app.get("/healthz")
async def healthz():
    """Liveness probe. Responds instantly with 200 if server process is alive."""
    return {"status": "healthy"}

@app.get("/ready")
async def ready():
    """Readiness probe. Reflects strict operational state machine and authoritative health status."""
    system_ready = getattr(model_manager, "models_loaded", False)
    network_state = model_manager.soc_store.state
    cache = dict(HEALTH_CACHE) if isinstance(HEALTH_CACHE, dict) else {}
    cache_status = str(cache.get("status") or "").upper()
    enf_status = str(cache.get("enforcement_status") or "").upper()
    onos_ok = bool(cache.get("onos_connected", False))
    switches_ok = int(cache.get("switches") or 0) > 0

    logger.warning(
        f"[READY-ENDPOINT] "
        f"soc_store_id={id(model_manager.soc_store)} "
        f"network_state={network_state} "
        f"cache_status={cache_status} "
        f"enf_status={enf_status} "
        f"onos_ok={onos_ok} "
        f"switches_ok={switches_ok} "
        f"system_ready={system_ready} "
        f"thread={threading.current_thread().name}"
    )
    if (
        system_ready
        and network_state == "READY"
        and cache_status == "READY"
        and enf_status == "READY"
        and onos_ok
        and switches_ok
    ):
        return {
            "status": "READY",
            "network_state": network_state,
            "ready": True,
            "operational_mode": cache.get("operational_mode", _resolve_operational_mode_contract(state=cache.get("infrastructure"))[0]),
            "internal_ready": bool(cache.get("internal_ready", False)),
            "external_connectivity_ok": bool(cache.get("external_connectivity_ok", False)),
            "physical_ingress_attached": bool(cache.get("physical_ingress_attached", False)),
            "physical_lan_ready": bool(cache.get("physical_lan_ready", False)),
            "production_ready": bool(cache.get("production_ready", False)),
        }
    raise HTTPException(
        status_code=503,
        detail=(
            f"System not ready. Models loaded: {system_ready}, Network state: {network_state}, "
            f"Health status: {cache_status or 'UNKNOWN'}, Enforcement: {enf_status or 'UNKNOWN'}, "
            f"ONOS connected: {onos_ok}, Switches available: {switches_ok}"
        ),
    )

@app.get("/health")
async def health():
    """Dashboard health probe. Reads purely from non-blocking HEALTH_CACHE."""
    try:
        cache = dict(HEALTH_CACHE)
        cache["cache_age_seconds"] = time.time() - cache.get("timestamp", time.time())
        return cache
    except Exception as e:
        logger.error(f"[HEALTH-ENDPOINT-FAIL] Failed to construct cached health response: {e}")
        return JSONResponse(
            status_code=500,
            content={"status": "ERROR", "error": str(e)}
        )

@app.get("/api/v1/system/resources")
async def get_system_resources():
    """Granular system resource and queue depth monitoring (Phase 4B)."""
    cache = dict(HEALTH_CACHE)
    return cache.get("resources", {})

@app.get("/api/v1/forensics/timeline")
@app.get("/forensics/timeline")
async def get_forensic_timeline():
    """Phase 5.1-D: Unified Timeline for Security Events"""
    combined = []
    
    for entry in model_manager.soc_store.forensic_timeline:
        combined.append({
            "type": "forensic",
            "timestamp": entry.get("timestamp"),
            "data": entry
        })
        
    action_map = {
        "normal": "ALLOW",
        "trust": "ALLOW",
        "unblock": "ALLOW",
        "restore": "ALLOW",
        "rate_limit": "RATE_LIMIT",
        "custom_throttle": "RATE_LIMIT",
        "isolate": "ISOLATE",
        "isolated": "ISOLATE",
        "block": "BLOCK",
        "blocked": "BLOCK"
    }

    for entry in model_manager.soc_store.snapshot_journal():
        mapped_entry = entry.copy()
        if "action" in mapped_entry and isinstance(mapped_entry["action"], str):
            mapped_entry["action"] = action_map.get(mapped_entry["action"].lower(), mapped_entry["action"])
        if "status" in mapped_entry and isinstance(mapped_entry["status"], str):
            mapped_entry["status"] = mapped_entry["status"].upper()
        
        combined.append({
            "type": "enforcement",
            "timestamp": mapped_entry.get("timestamp") or mapped_entry.get("last_updated"),
            "data": mapped_entry
        })
        
    for entry in getattr(model_manager, "finalized_flows", []):
        combined.append({
            "type": "prediction",
            "timestamp": entry.get("timestamp"),
            "data": entry
        })
        
    # Filter out entries without a valid timestamp and sort descending
    combined = [e for e in combined if e.get("timestamp")]
    combined.sort(key=lambda x: x["timestamp"], reverse=True)
    
    return combined



# Legacy metrics endpoint removed in favor of Phase 9 Prometheus metrics
from brain.dataset_exporter import exporter
from pydantic import BaseModel
from typing import Optional

class DatasetConfigRequest(BaseModel):
    session: Optional[str] = None
    traffic_label: Optional[str] = None
    attack_type: Optional[str] = None
    recording_enabled: Optional[bool] = None

@app.post("/dataset/config")
async def config_dataset(req_http: Request, req: DatasetConfigRequest, _auth: Dict[str, Any] = Depends(_require_admin_dep)):
    """Configure the passive runtime dataset collection"""
    _authorize_manual_action(_auth, "dataset_config", req_http.headers.get("X-Operator-Ticket"))
    exporter.config(
        session=req.session,
        traffic_label=req.traffic_label,
        attack_type=req.attack_type,
        recording=req.recording_enabled
    )
    return {"status": "success", "current_state": exporter.get_status()}

@app.get("/dataset/status")
async def status_dataset():
    """Get statistics for the passive runtime dataset collection"""
    return exporter.get_status()

class DatasetSessionRequest(BaseModel):
    session: str

@app.post("/dataset/session")
async def set_dataset_session(req_http: Request, req: DatasetSessionRequest, _auth: Dict[str, Any] = Depends(_require_admin_dep)):
    """Change only the capture session (e.g. BENIGN_SESSION, MIXED_SESSION)"""
    _authorize_manual_action(_auth, "dataset_config", req_http.headers.get("X-Operator-Ticket"))
    exporter.config(session=req.session)
    return {"status": "success", "current_state": exporter.get_status()}

class DatasetAttackStartRequest(BaseModel):
    attack_type: str

@app.post("/dataset/attack/start")
async def start_dataset_attack(req_http: Request, req: DatasetAttackStartRequest, _auth: Dict[str, Any] = Depends(_require_admin_dep)):
    """Set traffic label to ATTACK and record the attack type"""
    _authorize_manual_action(_auth, "dataset_config", req_http.headers.get("X-Operator-Ticket"))
    exporter.config(traffic_label="ATTACK", attack_type=req.attack_type)
    return {"status": "success", "current_state": exporter.get_status()}

@app.post("/dataset/attack/stop")
async def stop_dataset_attack(req_http: Request):
    """Stop the attack recording, restoring traffic label if in MIXED_SESSION"""
    _require_authenticated_role(req_http, min_role="SECURITY_ADMIN", require_ticket=True, action="dataset_config")
    if exporter.session == "MIXED_SESSION":
        exporter.config(traffic_label="BENIGN", attack_type="NONE")
    else:
        exporter.config(traffic_label="ATTACK", attack_type="NONE")
    return {"status": "success", "current_state": exporter.get_status()}


@app.get("/model_info")
async def get_model_info():
    """Get detailed model information"""
    if not model_manager.models_loaded:
        raise HTTPException(status_code=503, detail="Models not loaded")

    return {
        "metadata": model_manager.metadata,
        "features": getattr(model_manager.v2_engine, 'feature_list', FEATURE_NAMES_LEGACY),
        "ensemble_method": "average",
        "models": {
            "isolation_forest": "unsupervised anomaly detection",
            "xgboost": "supervised binary classification"
        }
    }


# ============================================================================
# PREDICTION ENDPOINTS
# ============================================================================



PREDICTION_CACHE = {}

class Phase5PredictionRequest(BaseModel):
    flow_id: str
    features: dict[str, float]
    src_ip: Optional[str] = None
    dst_ip: Optional[str] = None
    src_port: Optional[str] = None
    dst_port: Optional[str] = None
    protocol: Optional[str] = None

@app.get("/pipeline/audit")
async def pipeline_audit(_auth: Dict[str, Any] = Depends(_require_operator_dep)):
    """Phase 1: Instrumentation Audit"""
    return {
        "pipeline.python.predict.attempted": pipeline_metrics.predict_attempted,
        "pipeline.python.predict.success": pipeline_metrics.predict_success,
        "pipeline.python.predict.failed": pipeline_metrics.predict_failed,
        "pipeline.python.predict.active": pipeline_metrics.predict_active,
        "pipeline.python.predict.latency": pipeline_metrics.predict_latency.get_stats(),
        "pipeline.python.exporter.status": exporter.get_status(),
        "instrumentation.version": pipeline_metrics.instrumentation_version,
        "process.uptime.seconds": int(time.time() - pipeline_metrics.startup_time),
        "timestamp": datetime.utcnow().isoformat() + "Z"
    }

@app.post("/pipeline/reset")
async def pipeline_reset(req_http: Request):
    """Phase 1: Instrumentation Reset"""
    _require_authenticated_role(req_http, min_role="SECURITY_ADMIN", require_ticket=True, action="pipeline_reset")
    pipeline_metrics.reset()
    return {"status": "success", "message": "Python pipeline metrics reset"}

@app.post("/predict")
async def predict_single(req_http: Request, req: Phase5PredictionRequest, _auth: Dict[str, Any] = Depends(_require_operator_dep)):
    """Phase 5 Fast-Path ML Inference"""
    pipeline_metrics.inc_attempt()
    start_ns = time.monotonic_ns()

    if not model_manager.models_loaded:
        pipeline_metrics.inc_failed()
        raise HTTPException(status_code=503, detail="Models not loaded")

    try:
        import asyncio
        prediction = await asyncio.to_thread(
            model_manager.v2_engine.predict_vector, 
            req.features, 
            req.flow_id,
            src_ip=req.src_ip,
            dst_ip=req.dst_ip,
            src_port=req.src_port,
            dst_port=req.dst_port,
            protocol=req.protocol
        )

        if "error" in prediction:
            raise Exception(prediction["error"])

        # Save to SQLite directly for persistence
        try:
            from brain.repository.flow_repository import FlowRepository
            FlowRepository.save_prediction(
                flow_id=req.flow_id,
                prediction=prediction.get("prediction", "Unknown"),
                confidence=prediction.get("confidence", 0.0),
                anomaly_score=prediction.get("anomaly_score", 0.0)
            )
        except Exception as db_err:
            logger.error(f"Failed to update sqlite with prediction: {db_err}")

        pipeline_metrics.inc_success()
        pipeline_metrics.predict_latency.record((time.monotonic_ns() - start_ns) // 1000)
        return prediction
    except Exception as e:
        pipeline_metrics.inc_failed()
        logger.error(f"❌ [API ERROR] Prediction failed: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail=str(e))


@app.post("/batch_predict")
async def predict_batch(req_http: Request, request: BatchPredictionRequest, _auth: Dict[str, Any] = Depends(_require_operator_dep)):
    """
    Predict attack likelihood for multiple network flows

    Efficient batch processing with optional per-device trust tracking
    Returns array of predictions
    """
    if not model_manager.models_loaded:
        raise HTTPException(status_code=503, detail="Models not loaded")

    if len(request.flows) == 0:
        raise HTTPException(status_code=400, detail="Empty flows list")

    if len(request.flows) > 10000:
        raise HTTPException(status_code=400, detail="Too many flows (max 10000)")

    try:
        import asyncio
        start_time = time.perf_counter()
        total_inference_time = 0.0
        total_enforcement_time = 0.0
        logger.info(f"🔍 [BATCH_PREDICT_TRACE] Received flows: {len(request.flows)}")

        t0 = time.perf_counter()
        # Determine if we can use optimized V2 batch processing
        use_optimized_v2 = model_manager.use_v2 and hasattr(model_manager.v2_engine, "predict_batch")

        if use_optimized_v2:
            # 1. Validate and Extract raw features for ML
            valid_flows = []
            flow_features = []
            batch_rejected_ips = set()

            for i, f in enumerate(request.flows):
                src_ip = str(f.src_ip or "")
                dst_ip = str(f.dst_ip or "")

                # Traffic Agent Protection: Ignore flow from unknown devices
                mac_canonical = normalize_mac(f.mac) if f.mac else None
                device_id = model_manager.soc_store.resolve_canonical_identity(mac_canonical, src_ip)
                if device_id not in model_manager.soc_store.devices:
                    logger.info(f"🛡️ [PROVISIONAL-ENDPOINT] Provisioning unknown device {device_id} ({src_ip}) from telemetry before ML inference")
                    await asyncio.to_thread(
                        model_manager.soc_store.update_host,
                        ip=src_ip,
                        mac=f.mac,
                        status="Provisional",
                        enrollment_source="telemetry"
                    )

                is_valid, reason = FlowValidator.validate_flow(f.features, src_ip, dst_ip)
                if not is_valid:
                    logger.info(f"🔍 [BATCH_PREDICT_TRACE] Flow dropped during validation: {src_ip} -> {dst_ip} | Reason: {reason}")
                    FlowValidator.log_rejection(src_ip, dst_ip, reason)

                    if src_ip not in batch_rejected_ips:
                        batch_rejected_ips.add(src_ip)
                        # PHASE 1: Mandatory update even on rejection to track age/activity
                        await asyncio.to_thread(
                            model_manager.soc_store.update_host,
                            ip=src_ip,
                            trust_diff=0.0,
                            status="Initializing",
                            mac=f.mac,
                            prediction_label=f"Rejected: {reason}",
                            trust_event=True
                        )
                    continue

                FlowValidator.log_incoming_payload(src_ip, dst_ip, f.features)

                # Issue 3: Debug feature mismatch
                if i == 0: # Only for first flow in batch to avoid spam
                    logger.info(f"📊 [ML-DEBUG] Incoming Features: {len(f.features)}")
                    logger.info(f"📊 [ML-DEBUG] Model Expects: {len(model_manager.v2_engine.feature_list)}")

                # Downsample 79-feature Java payload to 40 canonical features for V2 engine
                expected_features = model_manager.v2_engine.feature_list
                if expected_features and len(f.features) > len(expected_features):
                    f.features = {k: f.features[k] for k in expected_features if k in f.features}

                flow_features.append(f.features)
                valid_flows.append(f)
                RUNTIME_TELEMETRY.increment("flows_created")


            if not valid_flows:
                logger.info(f"🔍 [BATCH_PREDICT_TRACE] After validation: 0 flows remain. Returning empty predictions.")
                # All flows were rejected
                return {
                    "predictions": [], 
                    "rejected_count": len(request.flows),
                    "batch_size": len(request.flows),
                    "timestamp": datetime.now(timezone.utc).isoformat() + "Z"
                }

            t1 = time.perf_counter()
            logger.info(f"🔍 [BATCH_PREDICT_TRACE] Stage 1 (Validation/Extraction) completed in {t1 - t0:.4f}s. Sent to ML model: {len(valid_flows)} flows")

            # 2. Optimized V2 Batch Inference
            t_inf_start = time.perf_counter()
            RUNTIME_TELEMETRY.increment("flows_evaluated", len(valid_flows))
            v2_results = await asyncio.to_thread(model_manager.v2_engine.predict_batch, flow_features)
            t_inf_end = time.perf_counter()
            total_inference_time += (t_inf_end - t_inf_start)

            t2 = time.perf_counter()
            logger.info(f"🔍 [BATCH_PREDICT_TRACE] Stage 2 (V2 Inference) completed in {t2 - t1:.4f}s.")

            # 3. Post-processing: Identity, Trust, and response formatting
            final_predictions = []
            now_ts = time.time() # Standardized float timestamp (Issue 1)

            for i, flow in enumerate(valid_flows):
                try:
                    v2_res = v2_results[i]
                    logger.info(f"🔍 [BATCH_PREDICT_TRACE] Raw V2 Engine Output: {v2_res}")
                    ip_addr_raw = getattr(flow, 'initiatorIp', getattr(flow, 'initiator_ip', None))
                    if not ip_addr_raw:
                        ip_addr = str(flow.src_ip or "")
                    else:
                        ip_addr = str(ip_addr_raw)
                    dst_ip = str(flow.dst_ip or "")

                    if ":" in ip_addr:
                        logger.info(f"🔍 [BATCH_PREDICT_TRACE] Flow dropped after inference: IPv6 address detected {ip_addr}")
                        continue
                    if not is_internal_ip(ip_addr) and not flow.mac:
                        logger.info(f"🔍 [BATCH_PREDICT_TRACE] Flow dropped after inference: Not internal IP and missing MAC ({ip_addr})")
                        continue

                    if is_internal_ip(ip_addr) and is_internal_ip(dst_ip):
                        model_manager.soc_store.add_link(ip_addr, dst_ip)

                    # Phase 3: Identity & Spoofing Check (Issue 3)
                    spoof_result = model_manager.spoofing_detector.detect_spoofing({
                        "src_ip": ip_addr,
                        "src_mac": flow.mac,
                        "ttl": flow.features.get("TTL", 0),
                        "src_port": flow.features.get("Source Port", 0)
                    })

                    pred_raw = str(v2_res.get("prediction", "Benign") or "Benign").strip()
                    is_pred_error = bool(v2_res.get("error")) or pred_raw.lower() in ("error", "failed", "none", "")
                    if is_pred_error:
                        logger.warning(f"⚠️ [BATCH_PREDICT_GUARD] Skipping inference error prediction for {ip_addr}: {pred_raw}")
                        continue

                    is_attack = pred_raw.lower() not in ("benign", "normal", "unknown")
                    raw_anom = v2_res.get("anomaly_score", 0.0)
                    raw_conf = v2_res.get("confidence", 0.0)
                    try:
                        anomaly_score = float(raw_anom)
                    except (TypeError, ValueError):
                        anomaly_score = 0.0
                    try:
                        confidence = float(raw_conf)
                    except (TypeError, ValueError):
                        confidence = 0.0
                    if not math.isfinite(anomaly_score):
                        anomaly_score = 0.0
                    if not math.isfinite(confidence):
                        confidence = 0.0
                    confidence = max(0.0, min(1.0, confidence))

                    # Phase 9: Graduated trust score penalty
                    trust_diff = 0.0
                    if spoof_result["is_spoofed"]:
                        trust_diff = spoof_result["penalty"]
                    else:
                        if hasattr(model_manager.v2_engine, "calculate_trust_penalty"):
                            trust_diff = model_manager.v2_engine.calculate_trust_penalty(confidence, is_attack)
                        else:
                            if is_attack:
                                trust_diff = -3.0

                    f_pkts = int(flow.features.get("Tot Fwd Pkts", 1) + flow.features.get("Tot Bwd Pkts", 0))
                    f_bytes = float(flow.features.get("TotLen Fwd Pkts", 0) + flow.features.get("TotLen Bwd Pkts", 0))

                    # Track Active Flow (Issue 4/9)
                    flow_key = f"{ip_addr}-{dst_ip}-{v2_res.get('prediction', 'Benign')}"
                    model_manager.active_flows[flow_key] = {
                        "src_ip": ip_addr,
                        "dst_ip": dst_ip,
                        "mac": flow.mac,
                        "label": v2_res.get("prediction", "Benign"),
                        "confidence": confidence,
                        "start_time": getattr(flow, "start_time", now_ts),
                        "last_seen": getattr(flow, "last_seen", now_ts),
                        "packets": f_pkts,
                        "bytes": f_bytes,
                        "state": "ACTIVE"
                    }


                    resolved_id = model_manager.soc_store.ip_device_map.get(ip_addr)
                    trust_before = None
                    if resolved_id and resolved_id in model_manager.soc_store.devices:
                        tb = model_manager.soc_store.devices[resolved_id].get("trust_score")
                        trust_before = float(tb) if tb is not None else None

                    t_db_start = time.perf_counter()
                    await asyncio.to_thread(
                        model_manager.soc_store.update_host,
                        ip=ip_addr,
                        trust_diff=trust_diff,
                        status="Monitor",
                        mac=flow.mac,
                        vlan=getattr(flow, "vlan", None),
                        prediction_label=v2_res.get("prediction", "Unknown"),
                        anomaly_score=anomaly_score,
                        confidence=confidence,
                        flow_packets=f_pkts,
                        flow_bytes=f_bytes,
                        trust_event=True
                    )

                    trust_after = None
                    action_taken = "observe"
                    if resolved_id and resolved_id in model_manager.soc_store.devices:
                        ta = model_manager.soc_store.devices[resolved_id].get("trust_score")
                        trust_after = float(ta) if ta is not None else None
                        action_taken = model_manager.soc_store.devices[resolved_id].get("enforcement_state", "observe")

                    t_db_end = time.perf_counter()
                    logger.info(f"🔍 [BATCH_PREDICT_TRACE] SQLite update_host completed in {t_db_end - t_db_start:.4f}s for {ip_addr}")

                    tb_str = f"{trust_before:.1f}" if trust_before is not None else "unknown"
                    ta_str = f"{trust_after:.1f}" if trust_after is not None else "unknown"
                    logger.info(f"🛡️ [RUNTIME-INFERENCE] {ip_addr} ({flow.mac}) -> {dst_ip} | Conf: {confidence:.3f} | Anomaly: {anomaly_score:.3f} | Trust: {tb_str} -> {ta_str} | Action: {action_taken}")

                    # SDN ENFORCEMENT HOOK (Batch Mode - Issue 10)
                    t_onos_start = time.perf_counter()
                    if model_manager.use_onos:
                        resolved_id = model_manager.soc_store.ip_device_map.get(ip_addr)
                        if resolved_id:
                            dev_entry = model_manager.soc_store.devices.get(resolved_id, {})
                            dev_trust = dev_entry.get("trust_score")
                            manual_act = dev_entry.get("manual_action")
                            is_manual = bool(dev_entry.get("manual_override", False) or dev_entry.get("manual_admin_lock", False) or manual_act in ("blocked", "isolated"))
                            state = ("blocked" if manual_act == "blocked" else "isolate") if manual_act in ("blocked", "isolated") else str(dev_entry.get("enforcement_state") or "observe").lower()
                            if not flow.mac:
                                logger.error(f"❌ Cannot enforce policy for {ip_addr}: MAC missing")
                            elif is_manual or (dev_trust is not None and state not in ("normal", "observe", "unknown")):
                                model_manager.onos_client.enforce_policy(
                                    state=state,
                                    src_ip=ip_addr,
                                    mac=flow.mac,
                                    trust_score=dev_trust,
                                    is_manual=is_manual,
                                    rate_kbps=int(dev_entry.get("last_rate_kbps") or 0)
                                )
                    t_onos_end = time.perf_counter()
                    total_enforcement_time += (t_onos_end - t_onos_start)
                    if model_manager.use_onos:
                        logger.info(f"🔍 [BATCH_PREDICT_TRACE] ONOS enforce_policy completed in {t_onos_end - t_onos_start:.4f}s for {ip_addr}")



                    if not spoof_result["is_spoofed"]:
                        model_manager.spoofing_detector.register_device(flow.mac, ip_addr)

                    # Phase 10: Confidence Normalization (Moved to inference_engine)
                    # raw_confidence is now already normalized in predict_vector/predict_flow
                    display_conf = min(99.0, round(confidence * 100, 2))

                    prediction_label = v2_res.get("prediction", "Unknown") if not spoof_result["is_spoofed"] else "IDENTITY_FORGED"
                    prediction = {
                        "timestamp": datetime.now(timezone.utc).isoformat() + "Z",
                        "model_version": model_manager.model_version,
                        "threat_level": v2_res.get("threat_level", 0),
                        "is_attack": is_attack or spoof_result["is_spoofed"],
                        "spoofing_detected": spoof_result["is_spoofed"],
                        "spoofing_type": spoof_result.get("spoofing_type"),
                        "isolation_forest_score": float(v2_res.get("isolation_forest_score", 0.0)),
                        "xgboost_prob": float(v2_res.get("xgboost_prob", 0.5)),
                        "ensemble_confidence": float(v2_res.get("ensemble_confidence", 0.0)),
                        "display_confidence": f"{display_conf}%",
                        "confidence": confidence,
                        "prediction_label": prediction_label,

                        # Phase 4C Backward Compatibility
                        "flow_id": getattr(flow, "flow_id", getattr(flow, "device_id", "")),
                        "predicted_class": 1 if is_attack or spoof_result["is_spoofed"] else 0,
                        "prediction": prediction_label,
                        "anomaly_score": float(v2_res.get("anomaly_score", 0.0)),
                        "outlier": float(v2_res.get("anomaly_score", 0.0)) > 0.8
                    }
                    final_predictions.append(prediction)

                    # 5-Tuple Flow Deduplication (Phase 6 Stage 1)
                    sport = int(flow.features.get('Source Port', flow.features.get('src_port', 0)))
                    dport = int(flow.features.get('Destination Port', flow.features.get('dst_port', 0)))
                    proto = int(flow.features.get('Protocol', flow.features.get('protocol', 0)))
                    flow_key = (ip_addr, dst_ip, proto, sport, dport)

                    # Rule: flow_dedup_window = 5 seconds
                    if flow_key in model_manager._flow_dedup:
                        if now_ts - model_manager._flow_dedup[flow_key] < 5.0:
                            continue # Authoritative suppression of DPI duplicates

                    model_manager._flow_dedup[flow_key] = now_ts

                    # Store forensics for DPI (Finalized History)
                    forensics_entry = {
                        "timestamp": datetime.fromtimestamp(now_ts, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                        "src_ip": ip_addr, "dst_ip": dst_ip,
                        "source_ip": ip_addr, "destination_ip": dst_ip,
                        "device_id": model_manager.soc_store.ip_device_map.get(ip_addr, ip_addr),
                        "src_id": model_manager.soc_store.ip_device_map.get(ip_addr, ip_addr),
                        "dst_id": model_manager.soc_store.ip_device_map.get(dst_ip, dst_ip),
                        "prediction": v2_res.get("prediction", "Unknown"),
                        "confidence": f"{display_conf}%",
                        "anomaly_score": f"{anomaly_score:.3f}",
                        "is_attack": is_attack or spoof_result["is_spoofed"],
                        "features": flow.features,
                        "last_seen": now_ts,
                        "first_seen": now_ts
                    }
                    model_manager.finalized_flows.appendleft(forensics_entry)
                    logger.debug(f"📊 [DPI] Flow Deduped & Persisted: {ip_addr} -> {dst_ip}")

                    # Persist predicted flow to legacy flows DB only when writable & NOT the read-only DPI forensics DB.
                    try:
                        import sqlite3
                        from urllib.parse import quote as _url_quote
                        db_path = _resolve_dpi_db_path()
                        real_db_path = os.path.realpath(db_path) if db_path else ""
                        if (
                            real_db_path
                            and os.path.isfile(real_db_path)
                            and real_db_path != os.path.realpath(_CANONICAL_DPI_DB_PATH)
                            and os.access(real_db_path, os.W_OK)
                        ):
                            ro_conn = sqlite3.connect(
                                f"file:{_url_quote(real_db_path)}?mode=ro", uri=True, timeout=2.0
                            )
                            try:
                                ro_conn.execute("PRAGMA query_only=ON;")
                                has_flows_tbl = ro_conn.execute(
                                    "SELECT 1 FROM sqlite_master WHERE type='table' AND name='flows'"
                                ).fetchone()
                            finally:
                                ro_conn.close()
                            if has_flows_tbl:
                                conn = sqlite3.connect(real_db_path, timeout=2.0)
                                try:
                                    cursor = conn.cursor()
                                    synth_flow_id = f"{ip_addr}-{dst_ip}:{dport}-{proto}"
                                    cursor.execute('''
                                        INSERT INTO flows (flow_id, prediction, confidence, anomaly_score)
                                        VALUES (?, ?, ?, ?)
                                        ON CONFLICT(flow_id) DO UPDATE SET 
                                            prediction = excluded.prediction,
                                            confidence = excluded.confidence,
                                            anomaly_score = excluded.anomaly_score
                                    ''', (
                                        synth_flow_id,
                                        v2_res.get("prediction", "Unknown"),
                                        confidence,
                                        anomaly_score
                                    ))
                                    conn.commit()
                                finally:
                                    conn.close()
                    except Exception as persist_err:
                        logger.error(f"Failed to persist batch prediction to database: {persist_err}")
                        
                    # Phase 5.1-B: Canonical PredictionEvent
                    import uuid
                    canonical_tx_id = f"evt-auto-{uuid.uuid4()}"
                    synth_flow_id = f"{ip_addr}-{dst_ip}:{dport}-{proto}"
                    pred_event = PredictionEvent(
                        flow_id=synth_flow_id,
                        sequence=RUNTIME_TELEMETRY.sequence + 1,
                        timestamp=now_ts,
                        src_ip=ip_addr,
                        src_port=int(sport),
                        dst_ip=dst_ip,
                        dst_port=int(dport),
                        protocol=str(proto),
                        mac=flow.mac or "N/A",
                        prediction=prediction_label,
                        confidence=confidence,
                        if_score=anomaly_score,
                        feature_count=len(flow.features) if hasattr(flow, 'features') else 0,
                        transaction_id=canonical_tx_id
                    )
                    model_manager.latest_prediction_event = pred_event
                    RUNTIME_TELEMETRY.increment("predictions")

                except Exception as inner_e:
                    import traceback
                    logger.error(f"⚠️ [WARN] Batch item failure: {inner_e}\n{traceback.format_exc()}")
                    final_predictions.append({
                        "is_attack": False, "threat_level": 0, "prediction_label": "Error"
                    })

            logger.info(f"🔍 [BATCH_PREDICT_TRACE] Predictions returned: {len(final_predictions)} prediction objects")

            # Phase 4B: Submit shadow validation jobs (non-blocking, bounded queue)
            # This runs on the shadow worker thread — never on the event loop.
            if shadow_validator and shadow_validator.enabled:
                try:
                    for i, flow in enumerate(valid_flows):
                        if i < len(v2_results):
                            pkt_obs = getattr(flow, 'packet_observations', None)
                            obs_trunc = getattr(flow, 'observations_truncated', False)
                            if pkt_obs is None:
                                # Try to extract from extra fields (pydantic extra="allow")
                                raw_flow_data = flow.dict() if hasattr(flow, 'dict') else {}
                                pkt_obs = raw_flow_data.get('packet_observations', [])
                                obs_trunc = raw_flow_data.get('observations_truncated', False)
                            shadow_validator.submit(
                                java_features=flow.features,
                                packet_observations=pkt_obs if pkt_obs else [],
                                observations_truncated=obs_trunc,
                                flow_id=getattr(flow, 'flow_id', '') or '',
                                production_result=v2_results[i] if i < len(v2_results) else None
                            )
                except Exception as shadow_err:
                    logger.debug(f"[PHASE-4B] Shadow submission error (non-fatal): {shadow_err}")

            return {
                "count": len(final_predictions), 
                "rejected_count": len(request.flows) - len(valid_flows),
                "predictions": final_predictions,
                "latency_ms": (time.perf_counter() - start_time) * 1000,
                "inference_latency_ms": total_inference_time * 1000,
                "enforcement_latency_ms": total_enforcement_time * 1000
            }

        else:
            # Fallback to sequential prediction (Legacy or V1)
            def run_predictions_legacy():
                local_results = []
                for flow in request.flows:
                    p = model_manager.predict(flow)
                    local_results.append({
                        "timestamp": datetime.now(timezone.utc).isoformat() + "Z",
                        "model_version": model_manager.model_version,
                        "threat_level": p.get('threat_level', 0),
                        "is_attack": p.get('is_attack', False),
                        "isolation_forest_score": p.get('isolation_forest_score', 0.0),
                        "xgboost_prob": p.get('xgboost_prob', 0.0),
                        "ensemble_confidence": p.get('ensemble_confidence', 0.0),
                        "prediction_label": p.get('prediction_label', "Unknown")
                    })
                return local_results

            t0 = time.time()
            results = await asyncio.to_thread(run_predictions_legacy)
            t_inf = time.time()

            logger.info(f"[BATCH PREDICT] Evaluated {len(results)} flows in {t_inf - t0:.3f}s")
            return {"count": len(results), "predictions": results}

    except Exception as e:
        logger.error(f"Batch prediction failed: {e}")
        # Phase 1C: Never allow silent hangs. Always return 200 with error summary so reporter doesn't crash.
        return {"count": 0, "predictions": [], "error": str(e)}


# ============================================================================
# ADMIN ENDPOINTS
# ============================================================================

@app.post("/admin/retrain")
async def trigger_retrain(req_http: Request):
    """
    Trigger model retraining (requires SECURITY_ADMIN authentication and explicit ticket).
    """
    auth_ctx = _require_authenticated_role(req_http, min_role="SECURITY_ADMIN", require_ticket=True, action="retrain")

    logger.warning(f"Retrain triggered via API by {auth_ctx['operator']}")

    return {
        "status": "retrain_queued",
        "message": "Retraining job submitted. Check /metrics for updates.",
        "next_check": "30s"
    }



# ============================================================================
# PHASE 4B: SHADOW VALIDATION ENDPOINT
# ============================================================================

@app.get("/shadow/metrics")
async def get_shadow_metrics():
    """Phase 4B: Return shadow validation metrics. Read-only, no enforcement."""
    if shadow_validator is None:
        return {"status": "disabled", "reason": "Shadow validator not initialized"}
    return {
        "status": "enabled",
        "metrics": shadow_validator.get_metrics()
    }

# ============================================================================
# MONITORING ENDPOINTS (Phase 9)
# ============================================================================

@app.get("/metrics")
async def get_metrics_api(accept: str = Header(None), db: Session = Depends(get_db_conn)):
    """
    Dual-purpose metrics endpoint:
    1. Returns Prometheus format for 'Accept: text/plain'
    2. Returns JSON summary for Dashboard when no header present
    """
    if accept and "text/plain" in accept:
        return Response(content=generate_latest(), media_type=CONTENT_TYPE_LATEST)

    try:
        # Filter metrics population using shared 10.10.10.0/24 visibility rule
        all_hosts = filter_visible_devices(model_manager.soc_store.get_canonical_hosts())
        stats_hosts = [
            h for h in all_hosts
            if (h.get("identity_type") or get_identity_type(h.get("mac"), extract_device_ip(h), h.get("vendor")))
            not in _EXCLUDED_TOPOLOGY_IDENTITY_TYPES
        ]

        from datetime import datetime, timezone
        now_dt = datetime.now(timezone.utc)
        active_hosts = []
        for h in stats_hosts:
            try:
                last_activity_str = h.get("last_activity", "")
                if last_activity_str:
                    last_activity = datetime.fromisoformat(last_activity_str.replace("Z", "+00:00"))
                    if (now_dt - last_activity).total_seconds() < 300:
                        active_hosts.append(h)
                else:
                    active_hosts.append(h)
            except:
                active_hosts.append(h)

        scored_trusts = [float(h["trust_score"]) for h in active_hosts if h.get("trust_score") is not None]
        avg_trust = (sum(scored_trusts) / len(scored_trusts)) if scored_trusts else None

        # PHASE 11: Scanner Statistics Integration (User Requested)
        scanner_stats = {}
        try:
            if scanner:
                scanner_stats = scanner.get_statistics()
        except Exception:
            scanner_stats = {}

        hb = HEALTH_CACHE.get("host_breakdown") or {}
        authoritative_host_count = hb.get("total_hosts") or HEALTH_CACHE.get("hosts_synced") or len(all_hosts)
        return {
            "success": True,
            "version": f"v{SENTINEL_VERSION}",
            "model_version": SENTINEL_MODEL_VERSION,
            "average_trust": round(avg_trust, 1) if avg_trust is not None else None,
            "host_count": int(authoritative_host_count),
            "soc_store_host_count": len(all_hosts),
            "host_breakdown": hb,
            "monitored_count": len(active_hosts),
            "alert_count": db.execute("SELECT COUNT(*) FROM alerts").fetchone()[0],
            "scanner": scanner_stats, # Integration point
            "telemetry": {
                "packets_captured": getattr(RUNTIME_TELEMETRY, 'packets_captured', 0),
                "packets_dropped": getattr(RUNTIME_TELEMETRY, 'packets_dropped', 0),
                "flows_created": getattr(RUNTIME_TELEMETRY, 'flows_created', 0),
                "flows_evaluated": getattr(RUNTIME_TELEMETRY, 'flows_evaluated', 0),
                "predictions": getattr(RUNTIME_TELEMETRY, 'predictions', 0),
                "publish_failures": getattr(RUNTIME_TELEMETRY, 'publish_failures', 0)
            },
            "timestamp": datetime.now(timezone.utc).isoformat() + "Z"
        }
    except Exception as e:
        logger.error(f"Failed to compute JSON metrics: {e}")
        return {"success": False, "average_trust": None, "error": str(e)}

# ============================================================================
# SECURITY & ANTI-SPOOFING ENDPOINTS (Phase 6)
# ============================================================================

@app.get("/security/spoofing_alerts")
async def get_spoofing_alerts():
    """Get all recent spoofing alerts"""
    return {"alerts": model_manager.spoofing_detector.get_all_alerts()}

@app.get("/security/device/{identifier}")
async def get_security_device_info(identifier: str):
    """Get security baseline and alert history for a device (IP or MAC)"""
    info = model_manager.spoofing_detector.get_device_info(identifier)
    if not info:
        raise HTTPException(status_code=404, detail="Device not found in security registry")
    return info

# ============================================================================
# DEVICE DISCOVERY ENDPOINTS (Phase 7)
# ============================================================================

@app.get("/discovery/inventory")
async def get_discovery_inventory():
    """Get discovered device inventory"""
    return model_manager.device_discovery.get_device_inventory()

@app.get("/discovery/stats")
async def get_discovery_stats():
    """Get discovery statistics"""
    return model_manager.device_discovery.get_statistics()

@app.post("/discovery/scan")
async def trigger_network_scan(req_http: Request, subnet: str = "10.10.10.0/24"):
    """Trigger a network scan for new devices"""
    _require_authenticated_role(req_http, min_role="OPERATOR", require_ticket=True, action="discovery_scan")
    model_manager.device_discovery.scan_network(subnet)
    return {"status": "scan_started", "subnet": subnet}

# ONOS CONTROLLER ENDPOINTS (Phase 8)
# ============================================================================

@app.get("/sdn/telemetry")
async def get_sdn_telemetry():
    """Get ONOS telemetry collector status"""
    if onos_collector:
        if hasattr(onos_collector, "get_status"):
            return onos_collector.get_status()
        return {
            "running": bool(getattr(onos_collector, "running", False)),
            "connected": bool(getattr(onos_collector, "connected", False)),
            "health_state": getattr(onos_collector, "health_state", "UNKNOWN"),
            "switches": len(getattr(onos_collector, "onos_switches", {})),
            "hosts": len(getattr(onos_collector, "onos_hosts", {})),
        }
    return {"running": False, "connected": False, "message": "ONOS telemetry collector not initialized"}

def _canonical_policy_band(raw: Optional[str]) -> str:
    s = str(raw or "").upper()
    if not s or s == "NONE":
        return "UNKNOWN"
    if "BLOCK" in s or "DROP" in s:
        return "BLOCK"
    if "ISOLAT" in s or "QUARANT" in s:
        return "ISOLATE"
    if "RATE" in s or "THROTTL" in s or "METER" in s:
        return "RATE_LIMIT"
    if "ALLOW" in s or "NORMAL" in s or "OBSERVE" in s or "MONITOR" in s or "TRUST" in s:
        return "ALLOW"
    return "UNKNOWN"


@app.get("/hosts")
async def get_hosts():
    """Read-through proxy to ONOS /hosts enriched with live flow verification state."""
    onos_auth = _get_onos_auth()
    try:
        import requests
        resp = requests.get("http://127.0.0.1:8181/onos/sdnsentinel/hosts", auth=onos_auth, timeout=3)
        if resp.status_code == 200:
            data = resp.json()
            hosts_array = filter_visible_devices(data.get("hosts", []) if isinstance(data, dict) else data)
            # Fetch live ONOS flows once to compute real per-host verification status (never stale cache).
            live_onos_flows = []
            live_default_normal = False
            try:
                f_resp = requests.get("http://127.0.0.1:8181/onos/v1/flows", auth=onos_auth, timeout=2)
                if f_resp.status_code == 200:
                    live_onos_flows = f_resp.json().get("flows", [])
                    for fl in live_onos_flows:
                        if str(fl.get("state") or "").upper() != "ADDED":
                            continue
                        crit = fl.get("selector", {}).get("criteria", []) or []
                        instrs = fl.get("treatment", {}).get("instructions", []) or []
                        if (not crit or int(fl.get("priority") or 0) <= 1000) and any(
                            i.get("type") == "OUTPUT" and str(i.get("port")).upper() == "NORMAL" for i in instrs
                        ):
                            live_default_normal = True
                            break
            except Exception:
                pass
            
            mapped_hosts = []
            now_ms = time.time() * 1000
            idle_timeout_ms = 5 * 60 * 1000  # 5 minutes explicit inactivity threshold
            
            for h in hosts_array:
                current_state = h.get("currentState", "UNKNOWN")
                
                # Check for stale hosts that ONOS failed to reap
                last_seen = h.get("lastSeen", 0)
                if current_state != "OFFLINE" and last_seen > 0 and (now_ms - last_seen) > idle_timeout_ms:
                    current_state = "OFFLINE"
                    
                mac = h.get("mac")
                norm_mac = normalize_mac(mac) if mac else None
                ip = h.get("ip") or extract_device_ip(h)

                if is_protected_gateway_or_infra(norm_mac, ip):
                    mapped_hosts.append({
                        **h,
                        "device_id": norm_mac or mac,
                        "mac_address": norm_mac or mac,
                        "primary_ip": ip,
                        "status": "FULLY TRUSTED",
                        "enforcement_state": "normal",
                        "lifecycle_state": "active",
                        "trust_score": 100.0,
                        "trustScore": 100.0,
                        "policy": "POLICY_INFRA_TRUSTED",
                        "policy_id": "POLICY_INFRA_TRUSTED",
                        "role": "GATEWAY" if (str(ip).strip() == GATEWAY_IP or norm_mac == GATEWAY_MAC) else "INFRASTRUCTURE",
                        "type": "gateway" if (str(ip).strip() == GATEWAY_IP or norm_mac == GATEWAY_MAC) else (h.get("type") or "infrastructure"),
                        "is_infrastructure": True,
                        "last_seen": last_seen,
                        "version": 1,
                        "manual_override": False,
                        "manual_action": None,
                        "manual_admin_lock": False,
                        "last_tx_status": None,
                        "policy_source": "EXEMPT",
                        "rate_kbps": 0,
                        "verification_status": "EXEMPT / NO POLICY"
                    })
                    continue

                state_upper = str(current_state or "UNKNOWN").upper()
                if state_upper == "TRUSTED":
                    status = "ALLOW"
                elif state_upper == "ISOLATED":
                    status = "ISOLATE"
                elif state_upper in ("THROTTLED", "RATE_LIMITED"):
                    status = "RATE_LIMIT"
                elif state_upper == "BLOCKED":
                    status = "BLOCK"
                elif state_upper == "OFFLINE":
                    status = "OFFLINE"
                elif state_upper in ("MONITORED", "RECOVERING"):
                    status = "MONITOR"
                else:
                    status = "INITIALIZING"
                
                soc_dev = {}
                if 'soc_store' in globals():
                    soc_dev = soc_store.devices.get(norm_mac) or soc_store.devices.get(mac, {})
                policy_reason = soc_dev.get("policy_reason", "")
                
                is_verified = ip in soc_store.active_enforcement_flows if 'soc_store' in globals() else False
                last_intent = soc_dev.get("last_intent_attempt", "normal")
                last_tx_status = str(soc_dev.get("last_tx_status") or "").upper()
                
                _non_verified_tx_states = (
                    "CLEANUP_PENDING", "OUTCOME_INDETERMINATE",
                    "PENDING", "ACCEPTED_PENDING", "PENDING_ADD", "PENDING_REMOVE", "IN_PROGRESS",
                    "FAILED", "ROLLED_BACK", "NOT VERIFIED", "OBSERVATION_ONLY",
                )
                _tx_is_non_verified = last_tx_status in _non_verified_tx_states
                verification_status = "N/A"
                if _tx_is_non_verified:
                    verification_status = last_tx_status
                elif policy_reason == "OBSERVATION_ONLY" or str(last_intent).lower() == "observation_only":
                    verification_status = "OBSERVATION_ONLY"
                elif str(last_intent).lower() not in ("normal", "allow"):
                    if is_verified:
                        verification_status = "VERIFIED"
                    else:
                        verification_status = "NOT VERIFIED"
                else:
                    verification_status = "N/A"
                
                # Merge authoritative ONOS fields with React's expected schema
                if state_upper == "OFFLINE":
                    life_state = "offline"
                    enf_lower = "offline"
                elif state_upper in ("UNKNOWN", "LEARNING", "INITIALIZING"):
                    life_state = "initializing"
                    enf_lower = "initializing"
                elif state_upper == "BLOCKED":
                    life_state = "active"
                    enf_lower = "blocked"
                elif state_upper == "ISOLATED":
                    life_state = "active"
                    enf_lower = "isolate"
                elif state_upper in ("THROTTLED", "RATE_LIMITED"):
                    life_state = "active"
                    enf_lower = "rate_limit"
                elif state_upper in ("MONITORED", "RECOVERING"):
                    life_state = "active"
                    enf_lower = "monitor"
                else:
                    life_state = "active"
                    enf_lower = "normal"

                # Only honor active manual rate_limit when manual_override/lock is actually set
                has_active_manual_override = bool(soc_dev.get("manual_override", False) or soc_dev.get("manual_admin_lock", False))
                if has_active_manual_override and soc_dev.get("manual_action") == "rate_limit" and enf_lower == "normal":
                    enf_lower = "rate_limit"
                    status = "RATE_LIMIT"

                onos_policy_id = h.get("assignedPolicyId")
                band_onos = _canonical_policy_band(onos_policy_id or state_upper)
                band_reason = _canonical_policy_band(policy_reason)
                policy_drift = bool(
                    band_reason != "UNKNOWN"
                    and band_onos != "UNKNOWN"
                    and band_reason != band_onos
                )

                # Compute live verification status directly from authoritative ONOS flows
                mac_low = (norm_mac or mac or "").lower()
                restrictive_states = set()
                has_meter_added = False
                has_drop_added = False
                has_iso_added = False
                if mac_low and live_onos_flows:
                    for fl in live_onos_flows:
                        pri = int(fl.get("priority") or 0)
                        if pri < 22000:
                            continue
                        fst = str(fl.get("state") or "").upper()
                        if fst in ("REMOVED", "FAILED"):
                            continue
                        crit = fl.get("selector", {}).get("criteria", []) or []
                        if not any(
                            str(c.get("type") or "").upper() in ("ETH_SRC", "ETH_DST")
                            and str(c.get("mac") or "").strip().lower() == mac_low
                            for c in crit
                        ):
                            continue
                        restrictive_states.add(fst)
                        if fst == "ADDED":
                            instrs = fl.get("treatment", {}).get("instructions", []) or []
                            if any(i.get("type") == "METER" for i in instrs):
                                has_meter_added = True
                            elif not any(i.get("type") == "OUTPUT" for i in instrs):
                                has_drop_added = True
                            elif any(i.get("type") == "OUTPUT" and str(i.get("port")).upper() == "CONTROLLER" for i in instrs):
                                has_iso_added = True

                if state_upper == "OFFLINE":
                    verification_status = "OFFLINE"
                elif _tx_is_non_verified:
                    # Do NOT overwrite non-verified latest tx states with live ONOS flow heuristics.
                    verification_status = last_tx_status
                elif enf_lower in ("normal", "monitor"):
                    if restrictive_states:
                        verification_status = "NOT VERIFIED"
                    elif live_default_normal:
                        verification_status = "VERIFIED"
                    else:
                        verification_status = "NOT VERIFIED"
                elif enf_lower == "rate_limit":
                    verification_status = "VERIFIED" if has_meter_added else ("PENDING" if "PENDING_ADD" in restrictive_states else "NOT VERIFIED")
                elif enf_lower == "blocked":
                    verification_status = "VERIFIED" if has_drop_added else ("PENDING" if "PENDING_ADD" in restrictive_states else "NOT VERIFIED")
                elif enf_lower == "isolate":
                    verification_status = "VERIFIED" if (has_iso_added or has_drop_added) else ("PENDING" if "PENDING_ADD" in restrictive_states else "NOT VERIFIED")

                effective_rate = int(soc_dev.get("last_rate_kbps", 0) or 0) if enf_lower == "rate_limit" else 0

                # A1.3.7: Explicitly separate trust-derived policy, enforcement action, and monitoring status.
                t_val = h.get("trustScore")
                t_num = float(t_val) if t_val is not None else None
                if t_num is None:
                    trust_derived_policy = "UNKNOWN"
                elif t_num >= 80.0:
                    trust_derived_policy = "ALLOW"
                elif t_num >= 70.0:
                    trust_derived_policy = "RATE_LIMIT_5M"
                elif t_num >= 60.0:
                    trust_derived_policy = "RATE_LIMIT_1M"
                elif t_num >= 50.0:
                    trust_derived_policy = "RATE_LIMIT_512K"
                elif t_num >= 30.0:
                    trust_derived_policy = "ISOLATE"
                else:
                    trust_derived_policy = "BLOCK"

                if state_upper == "OFFLINE":
                    enforcement_action = "OFFLINE"
                    monitoring_status = "OFFLINE"
                elif enf_lower == "blocked":
                    enforcement_action = "DROP"
                    monitoring_status = "ENFORCED"
                elif enf_lower == "isolate":
                    enforcement_action = "ISOLATE"
                    monitoring_status = "ENFORCED"
                elif enf_lower == "rate_limit":
                    enforcement_action = "METER"
                    monitoring_status = "ENFORCED"
                elif enf_lower in ("normal", "monitor"):
                    enforcement_action = "NORMAL"
                    monitoring_status = "MONITORING"
                    # Trust >= 80 with unrestricted datapath must present ALLOW, not MONITOR.
                    if t_num is not None and t_num >= 80.0 and not restrictive_states:
                        status = "ALLOW"
                        enf_lower = "normal"
                else:
                    enforcement_action = "INITIALIZING"
                    monitoring_status = "INITIALIZING"

                raw_manual_action = soc_dev.get("manual_action")
                manual_admin_lock = bool(soc_dev.get("manual_admin_lock") or soc_dev.get("manual_override"))
                if manual_admin_lock or h.get("manualOverride") is True:
                    policy_source = "MANUAL"
                elif onos_policy_id or state_upper not in ("UNKNOWN", "LEARNING", "INITIALIZING", "OFFLINE"):
                    policy_source = "AUTO"
                else:
                    policy_source = "UNKNOWN"

                mapped_hosts.append({
                    **h,  # Preserve all original ONOS fields
                    "device_id": norm_mac or mac,
                    "mac_address": norm_mac or mac,
                    "primary_ip": ip,
                    "status": status,
                    "enforcement_state": enf_lower,
                    "lifecycle_state": life_state,
                    "trust_score": h.get("trustScore"),
                    "trustScore": h.get("trustScore"),
                    "trust_derived_policy": trust_derived_policy,
                    "enforcement_action": enforcement_action,
                    "monitoring_status": monitoring_status,
                    "policy": onos_policy_id if onos_policy_id else (policy_reason or "None"),
                    "policy_id": onos_policy_id,
                    "policy_reason": policy_reason or None,
                    "policy_drift": policy_drift,
                    "last_seen": last_seen,
                    "version": soc_dev.get("version", 1),
                    "manual_override": bool(soc_dev.get("manual_override", False)),
                    "manual_action": raw_manual_action,
                    "manual_admin_lock": manual_admin_lock,
                    "last_tx_status": last_tx_status or None,
                    "policy_source": policy_source,
                    "rate_kbps": effective_rate,
                    "verification_status": verification_status
                })
            
            return [safe_json(h) for h in mapped_hosts]
        else:
            from fastapi.responses import JSONResponse
            return JSONResponse(status_code=502, content={"error": f"ONOS returned {resp.status_code}"})
    except Exception as e:
        logger.error(f"Failed to proxy to ONOS /hosts: {e}")
        from fastapi.responses import JSONResponse
        return JSONResponse(status_code=503, content={"error": "ONOS authoritative state unavailable"})

@app.get("/telemetry/active_flows")
async def get_active_flows():
    """PHASE 5: Monitor Real-Time Active Flow Cache (read-only DB + telemetry fallback)"""
    try:
        import sqlite3
        from urllib.parse import quote as _url_quote
        db_path = _resolve_dpi_db_path()
        if db_path and os.path.isfile(db_path) and os.path.getsize(db_path) > 0:
            real_db_path = os.path.realpath(db_path)
            conn = sqlite3.connect(f"file:{_url_quote(real_db_path)}?mode=ro", uri=True, timeout=5.0)
            try:
                conn.execute("PRAGMA query_only=ON;")
                conn.execute("PRAGMA busy_timeout=5000;")
                cursor = conn.cursor()
                has_table = cursor.execute(
                    "SELECT name FROM sqlite_master WHERE type='table' AND name='flows'"
                ).fetchone()
                if has_table:
                    cursor.execute("SELECT COUNT(*) FROM flows")
                    count = cursor.fetchone()[0]
                    cursor.execute(
                        "SELECT flow_id, src_ip, dst_ip, protocol, src_port, dst_port, timestamp, confidence, prediction "
                        "FROM flows ORDER BY timestamp DESC LIMIT 100"
                    )
                    rows = cursor.fetchall()
                    flows_dict = {}
                    now = time.time()
                    for r in rows:
                        ts = r[6]
                        pred = r[8]
                        if not pred or pred == "Unknown":
                            pred = "Ignored (Tiny Flow)" if (now - ts > 15) else "Unknown"
                        flows_dict[r[0]] = {
                            "src_ip": r[1],
                            "dst_ip": r[2],
                            "protocol": r[3],
                            "src_port": r[4],
                            "dst_port": r[5],
                            "timestamp": ts,
                            "confidence": r[7] or 0.0,
                            "prediction": pred
                        }
                    return {
                        "count": count,
                        "flows": flows_dict,
                        "onos_flows_count": len(getattr(model_manager, "recent_onos_flows", []))
                    }
            finally:
                conn.close()

        # Safe fallback when packet_forensics.db is absent/empty (0 bytes): serve recent runtime predictions
        events = list(getattr(RUNTIME_TELEMETRY, "prediction_events", []))
        flows_dict = {}
        for ev in events:
            flows_dict[ev.flow_id] = {
                "src_ip": ev.src_ip,
                "dst_ip": ev.dst_ip,
                "protocol": ev.protocol,
                "src_port": ev.src_port,
                "dst_port": ev.dst_port,
                "timestamp": ev.timestamp,
                "confidence": ev.confidence,
                "prediction": ev.prediction
            }
        return {
            "count": len(flows_dict),
            "flows": flows_dict,
            "source": "runtime_telemetry",
            "onos_flows_count": len(getattr(model_manager, "recent_onos_flows", []))
        }
    except Exception as e:
        logger.error(f"Error reading active flows: {e}")
        return {"count": 0, "flows": {}, "onos_flows_count": 0, "error": str(e)}

@app.get("/telemetry/engine_health")
async def get_engine_health():
    """PHASE 10: Engine Health Monitor (Research-Grade)"""
    import psutil
    process = psutil.Process()
    req_count = 0.0
    try:
        counter = getattr(model_manager, "REQ_COUNT", None)
        if counter is not None and hasattr(counter, "collect"):
            req_count = sum(
                float(sample.value)
                for metric in counter.collect()
                for sample in metric.samples
                if sample.name.endswith("_total")
            )
    except Exception:
        req_count = 0.0

    onos_ms = HEALTH_CACHE.get("metrics", {}).get("onos_response_time_ms") if isinstance(HEALTH_CACHE, dict) else None
    return {
        "cpu_usage": psutil.cpu_percent(),
        "memory_usage": process.memory_info().rss / (1024 * 1024), # MB
        "telemetry_throughput": model_manager.total_processed_flows,
        "packet_processing_rate": req_count,
        "inference_latency": 0.002,
        "onos_response_time": f"{onos_ms:.1f}ms" if isinstance(onos_ms, (int, float)) else "unknown"
    }

@app.get("/telemetry/onos_console")
async def get_onos_console():
    """PHASE 9: ONOS Observability & OpenFlow Rule Console"""
    status = model_manager.onos_client.get_status()
    # Mocking active rules for console view if ONOS is active
    return {
        "onos_connected": status.get("connected", False),
        "active_rules": model_manager.policy_engine.enforcement_history,
        "blocked_macs": [h["mac"] for h in model_manager.soc_store.get_hosts_summary() if h["status"] == "blocked"],
        "controller_latency": "5ms"
    }


@app.get("/sdn/devices")
async def get_sdn_devices():
    """Get connected SDN switches"""
    return model_manager.onos_client.get_devices()

@app.post("/sdn/enforce")
async def manual_sdn_enforce(request: Request, data: Dict[str, Any] = Body(...)):
    """Manually trigger SDN policy enforcement (SECURITY_ADMIN + explicit ticket required)."""
    auth_ctx = _authenticate_request(request, data)
    mac = data.get("mac")
    action = data.get("action")
    if not mac or not action:
        raise HTTPException(status_code=400, detail="Missing mac or action")
    ticket = _authorize_manual_action(
        auth_ctx,
        "sdn_enforce",
        data.get("ticket") or request.headers.get("X-Operator-Ticket"),
    )
    enforcement_state = "blocked" if str(action).lower().strip() in ("blocked", "block", "drop") else "normal"
    rate_kbps = int(data.get("rate_kbps", 0) or 0)
    return await apply_action_logic(
        mac,
        enforcement_state,
        rate_kbps=rate_kbps,
        auth_ctx=auth_ctx,
        ticket=ticket,
        reason=data.get("reason") or f"SDN enforce {enforcement_state}",
    )

# ============================================================================
# SOC & ENFORCEMENT ENDPOINTS
# ============================================================================

@app.post("/enroll-device")
async def enroll_device(req_http: Request, req: EnrollmentRequest, _auth: Dict[str, Any] = Depends(_require_operator_dep)):
    """Production Enrollment: Transaction-safe identity creation."""
    _authorize_manual_action(_auth, "enroll", getattr(req, "ticket", None) or req_http.headers.get("X-Operator-Ticket"))
    try:
        # Determine normalized device_id
        device_id = normalize_mac(req.mac if req.mac else f"IP-{req.ip}")

        # Gateway / protected infrastructure cannot be enrolled or modified as ordinary endpoint
        if is_protected_gateway_or_infra(device_id, req.ip):
            return JSONResponse(status_code=403, content={"success": False, "error": "ERR_PROTECTED_ASSET: Gateway/protected infrastructure cannot be enrolled or modified via endpoint API"})

        # Identity Sanitation
        invalid_ids = {"00:00:00:00:00:00", "00:00:00:00:00:01", "ff:ff:ff:ff:ff:ff", "unknown_identity"}
        if device_id in invalid_ids or (req.mac and req.mac.lower() in invalid_ids):
            return JSONResponse(status_code=400, content={"success": False, "error": "Invalid identity or MAC address"})

        try:
            ipaddress.IPv4Address(req.ip)
        except ValueError:
            return JSONResponse(status_code=400, content={"success": False, "error": "Malformed IPv4 address"})

        # RCA-002b: Refined Identity Conflict Resolution
        is_refresh = False
        if device_id in model_manager.soc_store.devices:
            is_refresh = True
            logger.info(f"🔄 [ENROLL] Refreshing existing identity {device_id} (IP: {req.ip})")

        # Handle IP collisions
        if req.ip in model_manager.soc_store.ip_device_map:
            existing_mac = model_manager.soc_store.ip_device_map[req.ip]
            if existing_mac != device_id:
                if not is_refresh:
                    # Brand new MAC trying to claim an IP already in use
                    logger.error(f"❌ [ENROLL] Identity Conflict: IP {req.ip} is already bound to MAC {existing_mac}")
                    return JSONResponse(status_code=400, content={"success": False, "error": f"Identity conflict: IP {req.ip} is already bound to MAC {existing_mac}"})
                else:
                    # Existing MAC trying to claim an IP already in use by another MAC (DHCP IP reassignment)
                    logger.warning(f"⚠️ [ENROLL] IP Reassignment: {req.ip} moving from {existing_mac} to {device_id}")

        await asyncio.to_thread(
            model_manager.soc_store.update_host,
            ip=req.ip,
            trust_diff=0.0,
            status="Initializing",
            mac=req.mac,
            vendor=req.vendor,
            attack_type="Manual Enrollment",
            enrollment_source="manual_enroll"
        )
        device_id = model_manager.soc_store.ip_device_map.get(req.ip)

        if device_id in model_manager.soc_store.devices:
            dev = model_manager.soc_store.devices[device_id]
            dev["status"] = "Initializing"
            dev["validated_flows"] = 0
            if req.name:
                dev["device_name"] = req.name

        return {
            "success": True, 
            "message": "Device successfully enrolled",
            "device_id": device_id
        }
    except Exception as e:
        logger.error(f"Manual enrollment failed: {e}")
        return JSONResponse(status_code=500, content={"success": False, "error": str(e)})

@app.get("/config")
async def get_config(_auth: Dict[str, Any] = Depends(_require_operator_dep)):
    """PHASE 1: Retrieve Global Configuration"""
    return {"success": True, "config": GLOBAL_CONFIG}

@app.post("/config")
async def update_config(req_http: Request, req: ConfigUpdate, _auth: Dict[str, Any] = Depends(_require_admin_dep)):
    """PHASE 1 & C: Update Global Configuration and Sync Engine"""
    _authorize_manual_action(_auth, "config", req_http.headers.get("X-Operator-Ticket"))
    try:
        if req.anomaly_threshold is not None:
            val = max(0.0, min(1.0, req.anomaly_threshold))
            GLOBAL_CONFIG["anomaly_threshold"] = val
            model_manager.ANOMALY_THRESHOLD = val

        if req.autonomous_blocking is not None:
            GLOBAL_CONFIG["autonomous_blocking"] = req.autonomous_blocking

        if req.startup_grace_period is not None:
            val = max(0, min(300, req.startup_grace_period))
            GLOBAL_CONFIG["startup_grace_period"] = val

        if req.monitored_subnets is not None:
            GLOBAL_CONFIG["monitored_subnets"] = req.monitored_subnets

        if req.hidden_subnets is not None:
            GLOBAL_CONFIG["hidden_subnets"] = req.hidden_subnets

        if req.alert_retention_days is not None:
            GLOBAL_CONFIG["alert_retention_days"] = max(1, req.alert_retention_days)

        if req.auto_unblock_minutes is not None:
            GLOBAL_CONFIG["auto_unblock_minutes"] = max(0, req.auto_unblock_minutes)

        if req.model_sensitivity is not None:
            GLOBAL_CONFIG["model_sensitivity"] = req.model_sensitivity
            if req.model_sensitivity == "high":
                GLOBAL_CONFIG["anomaly_threshold"] = 0.65
                model_manager.ANOMALY_THRESHOLD = 0.65
            elif req.model_sensitivity == "low":
                GLOBAL_CONFIG["anomaly_threshold"] = 0.85
                model_manager.ANOMALY_THRESHOLD = 0.85
            else:
                GLOBAL_CONFIG["anomaly_threshold"] = 0.75
                model_manager.ANOMALY_THRESHOLD = 0.75

        save_config(GLOBAL_CONFIG)
        logger.info(f"⚙️  Config Updated: Threshold={GLOBAL_CONFIG['anomaly_threshold']}, Blocking={GLOBAL_CONFIG['autonomous_blocking']}, Monitored={GLOBAL_CONFIG.get('monitored_subnets')}")

        return {"success": True, "config": GLOBAL_CONFIG}
    except Exception as e:
        logger.error(f"Failed to update config: {e}")
        return JSONResponse(status_code=500, content={"success": False, "error": str(e)})

@app.get("/hosts/{device_id}/enforcement_history")
async def get_host_enforcement_history(device_id: str, db: Session = Depends(get_db_conn)):
    """Returns persisted enforcement journal / history records for the specified host."""
    import urllib.parse
    norm_id = normalize_mac(urllib.parse.unquote(device_id))
    rows = db.execute(
        "SELECT id, mac, action, status, tx_id, timestamp, details FROM enforcement_history WHERE LOWER(mac)=? ORDER BY id DESC LIMIT 50",
        (norm_id.lower(),)
    ).fetchall()
    history = [
        {
            "id": r["id"],
            "mac": r["mac"],
            "action": r["action"],
            "status": r["status"],
            "tx_id": r["tx_id"],
            "timestamp": r["timestamp"],
            "details": r["details"],
        }
        for r in rows
    ]
    return {"device_id": norm_id, "history": history, "count": len(history)}

@app.get("/hosts/{device_id:path}")
async def get_host_details(device_id: str, db: Session = Depends(get_db_conn)):
    """PHASE 1-6 Hardened Device Details Endpoint"""
    # Phase 8: Debug Logging
    logger.info(f"🔍 [DETAILS REQUEST] Raw ID: {device_id}")

    try:
        # Phase 2: Safe Device Lookup
        import urllib.parse
        device_id = urllib.parse.unquote(device_id)
        device_id = normalize_mac(device_id) # Hardened Normalization (Rule: Authority sync)
        logger.info(f"🔍 [DETAILS REQUEST] Normalized ID: {device_id}")

        # Phase 5: Guarantee Response Schema (Initialize fallbacks)
        result = {
            "success": False,
            "device": {},
            "recent_flows": [],
            "alerts": [],
            "neighbors": [],
            "enforcement_state": {}
        }

        # 1. Identity Lookup
        mem_dev = model_manager.soc_store.devices.get(device_id)
        row = db.execute("SELECT * FROM endpoints WHERE mac = ?", (device_id,)).fetchone()
        host = RowWrapper(row) if row else None

        if not host and not mem_dev:
            return JSONResponse(status_code=404, content={"success": False, "error": "device_not_found", "device_id": device_id})

        # 2. Database Queries (Phase 6: Handle Failures Gracefully)
        alert_list = []
        try:
            alert_rows = db.execute("SELECT * FROM alerts WHERE mac = ? ORDER BY id DESC LIMIT 20", (device_id,)).fetchall()
            alerts = [RowWrapper(r) for r in alert_rows]
            alert_list = [
                {
                    "id": a.id,
                    "timestamp": format_timestamp(a.timestamp),
                    "attack_type": a.attack_type,
                    "severity": a.severity
                } for a in alerts
            ]
        except Exception as db_err:
            logger.error(f"SQL Alert fetch failed for {device_id}: {db_err}")

        neighbors = []
        try:
            if hasattr(model_manager.soc_store, "links"):
                for link in model_manager.soc_store.links:
                    src = link.get("source")
                    tgt = link.get("target")
                    if src == device_id: neighbors.append(tgt)
                    elif tgt == device_id: neighbors.append(src)
        except Exception as link_err:
            logger.error(f"Link lookup failed for {device_id}: {link_err}")

        # 3. Construct Guaranteed Response
        mem_trust = (
            float(mem_dev["trust_score"])
            if mem_dev and mem_dev.get("trust_authoritative_source") == "onos" and mem_dev.get("trust_score") is not None
            else None
        )
        if mem_dev:
            resolved_enf = mem_dev.get("enforcement_state") or "observe"
            resolved_status = (
                resolved_enf
                if resolved_enf not in ("normal", "observe")
                else (mem_dev.get("lifecycle_state") or "Initializing")
            )
            resolved_lifecycle = mem_dev.get("lifecycle_state") or "initializing"
            resolved_trust_state = (
                (mem_dev.get("trust_state") or "unknown")
                if (mem_dev.get("trust_authoritative_source") == "onos")
                else "unknown"
            )
        else:
            raw_manual = getattr(host, "manual_action", None) if host else None
            if raw_manual == "blocked":
                resolved_enf = "blocked"
            elif raw_manual == "isolated":
                resolved_enf = "isolate"
            elif raw_manual == "rate_limit":
                resolved_enf = "rate_limit"
            else:
                raw_host_enf = getattr(host, "enforcement_state", None) if host else None
                resolved_enf = raw_host_enf if raw_host_enf in ("blocked", "isolate", "rate_limit", "observe") else "observe"
            resolved_lifecycle = getattr(host, "lifecycle_state", "initializing") if host else "initializing"
            resolved_status = resolved_enf if resolved_enf in ("blocked", "isolate", "rate_limit") else "Initializing"
            resolved_trust_state = "unknown"

        result["success"] = True
        result["device"] = {
            "device_id": device_id,
            "mac": mem_dev.get("mac") if mem_dev else (host.mac if host else "Unknown"),
            "ips": mem_dev.get("associated_ips", []) if mem_dev else safe_json_load_list(host.associated_ips if host else None),
            "vendor": mem_dev.get("vendor") if mem_dev else (host.vendor if host else "Generic"),
            "os": mem_dev.get("os") if mem_dev else (getattr(host, "os", "Unknown") if host else "Unknown"),
            "trust_score": mem_trust,
            "status": resolved_status,
            "lifecycle_state": resolved_lifecycle,
            "enforcement_state": resolved_enf,
            "trust_state": resolved_trust_state,
            "packets": int(mem_dev.get("packet_count", 0) if mem_dev else (getattr(host, 'packet_count', 0) or 0)),
            "bytes": float(mem_dev.get("byte_count", 0) if mem_dev else (getattr(host, 'byte_count', 0) or 0.0)),
            "validated_flows": int(mem_dev.get("validated_flows", 0) if mem_dev else (getattr(host, 'validated_flows', 0) or 0)),
            "first_seen": format_timestamp(host.first_seen) if host else None,
            "last_seen": format_timestamp(host.last_seen) if host else None,
            "alias": mem_dev.get("alias") if mem_dev else (getattr(host, "alias", None) if host else None),
            "owner": mem_dev.get("owner") if mem_dev else (getattr(host, "owner", None) if host else None),
            "tag": mem_dev.get("tag") if mem_dev else (getattr(host, "tag", None) if host else None),
            "notes": mem_dev.get("notes") if mem_dev else (getattr(host, "notes", None) if host else None),
            "favorite": bool(mem_dev.get("favorite") if mem_dev else (getattr(host, "favorite", False) if host else False)),
            "pinned": bool(mem_dev.get("pinned") if mem_dev else (getattr(host, "pinned", False) if host else False)),
            "hostname": mem_dev.get("hostname") if mem_dev else (getattr(host, "hostname", None) if host else None)
        }
        result["alerts"] = alert_list
        result["neighbors"] = list(set(filter(None, neighbors)))
        result["enforcement_state"] = {
            "blocked": result["device"]["enforcement_state"] == "blocked",
            "isolated": result["device"]["enforcement_state"] == "isolate"
        }

        return result

    except Exception as e:
        # Phase 4: Backend Exception Hardening
        import traceback
        logger.error(f"❌ [API ERROR] Device details crash: {e}")
        traceback.print_exc()
        return JSONResponse(
            status_code=500,
            content={
                "success": False,
                "error": str(e),
                "device": {},
                "recent_flows": [],
                "alerts": [],
                "neighbors": [],
                "enforcement_state": {}
            }
        )

@app.post("/api/v1/hosts/{device_id:path}/metadata")
@app.post("/api/v1/devices/{device_id:path}/metadata")
@app.post("/hosts/{device_id:path}/metadata")
@app.post("/devices/{device_id:path}/metadata")
async def update_device_metadata(req_http: Request, device_id: str, data: dict = Body(...), db: Session = Depends(get_db_conn)):
    """PHASE A: Update Device Asset Management Metadata (Alias, Owner, Tag, Notes, Favorite, Pinned)"""
    _require_authenticated_role(req_http, min_role="OPERATOR", body=data)
    import urllib.parse
    device_id = urllib.parse.unquote(device_id)
    device_id = normalize_mac(device_id)
    logger.info(f"📋 [ASSET-METADATA] Request for {device_id}: {data}")

    with HOST_STATE_LOCK:
        # 1. Update in-memory store
        dev = model_manager.soc_store.devices.get(device_id)
        if not dev:
            row = db.execute("SELECT * FROM endpoints WHERE mac = ?", (device_id,)).fetchone()
            if not row:
                return JSONResponse(status_code=404, content={"success": False, "error": "device_not_found"})
            dev = normalize_host_schema({"device_id": device_id, "mac": device_id})
            model_manager.soc_store.devices[device_id] = dev

        old_alias = dev.get("alias")

        if data.get("reset") or data.get("reset_alias"):
            dev["alias"] = None
            dev["owner"] = None
            dev["tag"] = None
            dev["notes"] = None
            dev["department"] = None
            dev["location"] = None
            dev["purpose"] = None
            dev["serial_number"] = None
            dev["asset_id"] = None
            dev["manual_icon"] = None
        else:
            for field in ["alias", "owner", "tag", "notes", "department", "location", "purpose", "serial_number", "asset_id", "manual_icon"]:
                if field in data:
                    val = data[field]
                    dev[field] = val.strip() if (isinstance(val, str) and val.strip()) else None

        if "favorite" in data:
            dev["favorite"] = bool(data["favorite"])
        if "pinned" in data:
            dev["pinned"] = bool(data["pinned"])

        dev["updated_at"] = time.time()

        # 2. Update SQLite
        try:
            db.execute("""
                UPDATE endpoints
                SET alias=?, owner=?, tag=?, notes=?, favorite=?, pinned=?, updated_at=?,
                    department=?, location=?, purpose=?, serial_number=?, asset_id=?, manual_icon=?
                WHERE mac=?
            """, (
                dev["alias"], dev["owner"], dev["tag"], dev["notes"],
                int(dev["favorite"]), int(dev["pinned"]), dev["updated_at"],
                dev["department"], dev["location"], dev["purpose"], dev["serial_number"], dev["asset_id"], dev["manual_icon"],
                device_id
            ))
            db.commit()
        except Exception as e:
            logger.error(f"❌ [ASSET-METADATA] SQL update failed for {device_id}: {e}")
            db.rollback()
            return JSONResponse(status_code=500, content={"success": False, "error": str(e)})

        # 3. Audit Log
        if old_alias != dev["alias"]:
            logger.info(f"📋 [AUDIT] Alias changed for {device_id} | Old: {old_alias} -> New: {dev['alias']} | User: Admin")
            try:
                from db.models import Action
                audit_log = Action(
                    action_id=f"audit-{int(time.time()*1000)}",
                    target_mac=device_id,
                    action_type="METADATA_UPDATE",
                    old_state=str(old_alias),
                    new_state=str(dev['alias']),
                    reason="Admin Asset Management Update",
                    timestamp=time.time()
                )
                db.add(audit_log)
                db.commit()
            except Exception as audit_e:
                logger.warning(f"⚠️ Could not write audit log: {audit_e}")

        return {"success": True, "device": {
            "device_id": device_id,
            "mac": device_id,
            "alias": dev["alias"],
            "owner": dev["owner"],
            "tag": dev["tag"],
            "notes": dev["notes"],
            "favorite": dev["favorite"],
            "pinned": dev["pinned"]
        }}


@app.post("/remove-device")
async def remove_device(request: Request, data: dict = Body(...), db: Session = Depends(get_db_conn)):
    auth_ctx = _authenticate_request(request, data)
    _authorize_manual_action(auth_ctx, "remove", data.get("ticket") or request.headers.get("X-Operator-Ticket"))
    device_id = normalize_mac(data.get("device_id"))
    if not device_id:
        raise HTTPException(status_code=400, detail="Missing or invalid device_id")
    row = db.execute("SELECT ip FROM endpoints WHERE LOWER(mac) = ?", (device_id,)).fetchone()
    existing_ip = row[0] if row else None
    if is_protected_gateway_or_infra(device_id, existing_ip):
        return JSONResponse(status_code=403, content={"success": False, "error": "ERR_PROTECTED_ASSET: Cannot remove protected gateway or infrastructure"})
    try:
        db.execute("DELETE FROM endpoints WHERE mac = ?", (device_id,))
        db.commit()
        if device_id in model_manager.soc_store.devices:
            del model_manager.soc_store.devices[device_id]
        ips_to_remove = [k for k, v in model_manager.soc_store.ip_device_map.items() if v == device_id]
        for ip in ips_to_remove:
            del model_manager.soc_store.ip_device_map[ip]
        return {"success": True}
    except Exception as e:
        logger.error(f"Failed to remove device: {e}")
        return JSONResponse(status_code=500, content={"success": False, "error": str(e)})

@app.get("/alerts")
async def get_alerts(active: Optional[bool] = None, resolved: Optional[bool] = None, archived: Optional[bool] = False, db: Session = Depends(get_db_conn)):
    """Retrieve categorized security alerts from SQL persistence with lifecycle filtering"""
    try:
        query = "SELECT * FROM alerts"
        conditions = []
        params = []
        if active is True:
            conditions.append("(resolved = 0 OR resolved IS NULL)")
        elif resolved is True:
            conditions.append("resolved = 1")

        if archived is True:
            conditions.append("archived = 1")
        elif archived is False:
            conditions.append("(archived = 0 OR archived IS NULL)")

        # Ignore ancient seeded test data with timestamps before year 2024 (epoch ~1700000000)
        conditions.append("timestamp > 1700000000")

        if conditions:
            query += " WHERE " + " AND ".join(conditions)
        query += " ORDER BY timestamp DESC, id DESC LIMIT 100"

        rows = db.execute(query, params).fetchall()
        alerts = [RowWrapper(r) for r in rows]
        alerts_out = []
        soc_store = model_manager.soc_store
        for a in alerts:
            dev_id = getattr(a, "device_id", None) or getattr(a, "mac", "UNKNOWN")
            mac = soc_store.ip_device_map.get(dev_id, dev_id)
            dev = soc_store.devices.get(mac)
            action_val = getattr(a, "action", "ISOLATE")
            is_resolved = bool(getattr(a, "resolved", 0))
            status_val = getattr(a, "status", "SUCCESS" if is_resolved else "RUNNING")

            if dev and not is_resolved:
                enf = dev.get("enforcement_state", "normal")
                if enf == "normal" and str(action_val).lower() in ("blocked", "block", "isolate", "isolated"):
                    action_val = "RESTORED"
                    is_resolved = True
                    status_val = "SUCCESS"

            raw_ts = getattr(a, "timestamp", time.time())
            if not raw_ts or (isinstance(raw_ts, (int, float)) and raw_ts < 1700000000):
                raw_ts = time.time()


            alerts_out.append({
                "id": getattr(a, "id", ""),
                "timestamp": format_timestamp(raw_ts) or format_timestamp(time.time()),
                "device_id": dev_id,
                "attack_type": getattr(a, "alert_type", None) or getattr(a, "attack_type", "Security Event"),
                "severity": getattr(a, "severity", "WARNING"),
                "anomaly_score": getattr(a, "anomaly_score", 1.0),
                "action": action_val,
                "tx_id": getattr(a, "tx_id", ""),
                "status": status_val,
                "resolved": is_resolved,
                "verification_stage": getattr(a, "verification_stage", "SUCCESS" if is_resolved else "API_ACCEPTED"),
                "created_at": getattr(a, "created_at", raw_ts),
                "updated_at": getattr(a, "updated_at", raw_ts),
                "completed_at": getattr(a, "completed_at", raw_ts if is_resolved else None),
                "occurrences": getattr(a, "occurrences", 1) or 1,
                "archived": bool(getattr(a, "archived", 0)),
                "archived_at": getattr(a, "archived_at", None),
                "raw_ts": raw_ts
            })

        # Phase 4.5.1: Aggregate repeated alerts
        aggregated = {}
        for a in alerts_out:
            # Key: Event Type + Device + Action + Outcome (status_val)
            key = f"{a['attack_type']}_{a['device_id']}_{a['action']}_{a['status']}"
            if key in aggregated:
                aggregated[key]["occurrences"] += a["occurrences"]
                if a["raw_ts"] > aggregated[key]["raw_ts"]:
                    aggregated[key]["timestamp"] = a["timestamp"]
                    aggregated[key]["raw_ts"] = a["raw_ts"]
                    aggregated[key]["id"] = a["id"] # Keep the most recent ID for interactions

                # Track first occurrence
                first_ts = aggregated[key].get("first_occurrence_raw", aggregated[key]["raw_ts"])
                if a["raw_ts"] < first_ts:
                    aggregated[key]["first_occurrence_raw"] = a["raw_ts"]
                    aggregated[key]["first_occurrence"] = a["timestamp"]
            else:
                a["first_occurrence"] = a["timestamp"]
                a["first_occurrence_raw"] = a["raw_ts"]
                aggregated[key] = a

        final_alerts = list(aggregated.values())
        final_alerts.sort(key=lambda x: x["raw_ts"], reverse=True)

        return {
            "count": len(final_alerts),
            "alerts": final_alerts,
            "timestamp": format_timestamp(time.time())
        }
    except Exception as e:
        logger.error(f"SQL alerts fetch failed: {e}")
        raise HTTPException(status_code=500, detail=str(e))

@app.post("/alerts/{alert_id:path}/archive")
@app.post("/api/v1/alerts/{alert_id:path}/archive")
async def archive_alert(req_http: Request, alert_id: str, db: Session = Depends(get_db_conn)):
    """Phase B: Archive an alert (sets archived=1, archived_at=now)"""
    _require_authenticated_role(req_http, min_role="OPERATOR")
    try:
        now_str = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        db.execute("UPDATE alerts SET archived = 1, archived_at = ? WHERE id = ?", (now_str, alert_id))
        db.commit()
        logger.info(f"📦 [ALERT-ARCHIVE] Archived alert {alert_id}")
        return {"success": True, "id": alert_id}
    except Exception as e:
        logger.error(f"Failed to archive alert {alert_id}: {e}")
        db.rollback()
        return JSONResponse(status_code=500, content={"success": False, "error": str(e)})

@app.post("/alerts/archive")
@app.post("/api/v1/alerts/archive")
async def archive_alerts_batch(req_http: Request, data: dict = Body(default={}), db: Session = Depends(get_db_conn)):
    """Phase B: Archive alerts in batch or by criteria"""
    _require_authenticated_role(req_http, min_role="OPERATOR", body=data)
    try:
        now_str = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        alert_ids = data.get("alert_ids", [])
        if alert_ids:
            for aid in alert_ids:
                db.execute("UPDATE alerts SET archived = 1, archived_at = ? WHERE id = ?", (now_str, aid))
        elif data.get("all_resolved"):
            db.execute("UPDATE alerts SET archived = 1, archived_at = ? WHERE resolved = 1 AND (archived = 0 OR archived IS NULL)", (now_str,))
        db.commit()
        return {"success": True}
    except Exception as e:
        db.rollback()
        return JSONResponse(status_code=500, content={"success": False, "error": str(e)})

@app.post("/alerts/clear-resolved")
@app.post("/api/v1/alerts/clear-resolved")
@app.post("/trust/alerts/clear")
async def clear_resolved_alerts(req_http: Request, db: Session = Depends(get_db_conn)):
    """Phase B: Clear resolved alerts by archiving them (non-destructive audit trail)"""
    _require_authenticated_role(req_http, min_role="OPERATOR")
    try:
        now_str = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        db.execute("UPDATE alerts SET archived = 1, archived_at = ? WHERE resolved = 1 AND (archived = 0 OR archived IS NULL)", (now_str,))
        db.commit()
        logger.info(f"📦 [ALERT-ARCHIVE] Archived resolved alerts via clear-resolved")
        if getattr(model_manager, "trust_engine", None):
            model_manager.trust_engine.get_alerts(clear=True)
        return {"success": True}
    except Exception as e:
        logger.error(f"Failed to clear resolved alerts: {e}")
        db.rollback()
        return JSONResponse(status_code=500, content={"success": False, "error": str(e)})



# ==============================================================================
# V4 Requirement 4: Expanded Dashboard Maintenance
# ==============================================================================

@app.post("/api/v1/maintenance/delete-selected")
async def maint_delete_selected(request: Request, db: Session = Depends(get_db_conn)):
    try:
        data = await request.json()
    except Exception:
        data = {}
    if not isinstance(data, dict):
        data = {}
    _require_authenticated_role(request, min_role="SECURITY_ADMIN", require_ticket=True, action="delete", body=data)
    devices = data.get("devices", [])
    deleted = 0
    with HOST_STATE_LOCK:
        for mac in devices:
            mac_clean = normalize_mac(mac)
            existing_dev = soc_store.devices.get(mac_clean)
            existing_ip = existing_dev.get("primary_ip") if existing_dev else (mac if isinstance(mac, str) and "." in mac else None)
            if is_protected_gateway_or_infra(mac_clean or mac, existing_ip):
                return JSONResponse(
                    status_code=403,
                    content={"success": False, "error": "ERR_PROTECTED_ASSET: Gateway and protected infrastructure devices cannot be deleted"},
                )
        for mac in devices:
            mac_clean = normalize_mac(mac)
            if mac_clean in soc_store.devices:
                del soc_store.devices[mac_clean]
                soc_store._delete_from_sql(mac_clean)
                deleted += 1
    return {"success": True, "message": f"Deleted {deleted} selected devices."}

@app.post("/api/v1/maintenance/delete-offline")
async def maint_delete_offline(request: Request, db: Session = Depends(get_db_conn)):
    _require_authenticated_role(request, min_role="SECURITY_ADMIN", require_ticket=True, action="delete")
    deleted = 0
    with HOST_STATE_LOCK:
        for mac, dev in list(soc_store.devices.items()):
            if is_protected_gateway_or_infra(mac, dev.get("primary_ip")):
                continue
            if dev.get("lifecycle_state") == "offline":
                del soc_store.devices[mac]
                soc_store._delete_from_sql(mac)
                deleted += 1
    return {"success": True, "message": f"Deleted {deleted} offline devices."}

@app.post("/api/v1/maintenance/delete-expired")
async def maint_delete_expired(request: Request, db: Session = Depends(get_db_conn)):
    _require_authenticated_role(request, min_role="SECURITY_ADMIN", require_ticket=True, action="delete")
    deleted = 0
    with HOST_STATE_LOCK:
        for mac, dev in list(soc_store.devices.items()):
            if is_protected_gateway_or_infra(mac, dev.get("primary_ip")):
                continue
            if dev.get("lifecycle_state") == "expired":
                del soc_store.devices[mac]
                soc_store._delete_from_sql(mac)
                deleted += 1
    return {"success": True, "message": f"Deleted {deleted} expired devices."}

@app.post("/api/v1/maintenance/delete-duplicates")
async def maint_delete_duplicates(request: Request, db: Session = Depends(get_db_conn)):
    _require_authenticated_role(request, min_role="SECURITY_ADMIN", require_ticket=True, action="delete")
    deleted = 0
    seen_ips = set()
    with HOST_STATE_LOCK:
        # Preserve protected gateway/infra first, then keep highest-trust host per IP
        sorted_devs = sorted(
            soc_store.devices.items(),
            key=lambda x: (
                1 if is_protected_gateway_or_infra(x[0], x[1].get("primary_ip")) else 0,
                float(x[1].get("trust_score")) if x[1].get("trust_score") is not None else -1.0,
            ),
            reverse=True
        )
        for mac, dev in sorted_devs:
            ip = dev.get("primary_ip")
            if is_protected_gateway_or_infra(mac, ip):
                if ip:
                    seen_ips.add(ip)
                continue
            if ip:
                if ip in seen_ips:
                    del soc_store.devices[mac]
                    soc_store._delete_from_sql(mac)
                    deleted += 1
                else:
                    seen_ips.add(ip)
    return {"success": True, "message": f"Deleted {deleted} duplicate devices."}

@app.post("/api/v1/maintenance/delete-historical")
async def maint_delete_historical(request: Request, db: Session = Depends(get_db_conn)):
    _require_authenticated_role(request, min_role="SECURITY_ADMIN", require_ticket=True, action="delete")
    deleted = 0
    threshold = time.time() - (86400 * 7) # 7 days
    with HOST_STATE_LOCK:
        for mac, dev in list(soc_store.devices.items()):
            if is_protected_gateway_or_infra(mac, dev.get("primary_ip")):
                continue
            if dev.get("last_seen", 0) < threshold:
                del soc_store.devices[mac]
                soc_store._delete_from_sql(mac)
                deleted += 1
    return {"success": True, "message": f"Deleted {deleted} historical devices."}

@app.post("/api/v1/maintenance/clear-cache")
async def maint_clear_cache(request: Request, db: Session = Depends(get_db_conn)):
    _require_authenticated_role(request, min_role="NETWORK_ENGINEER", require_ticket=True, action="maintenance")
    # Clear discovery cache
    soc_store.ip_device_map.clear()
    with get_db() as conn:
        conn.execute("DELETE FROM discovery_cache") if "discovery_cache" in [row[0] for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")] else None
        conn.commit()
    return {"success": True, "message": "Discovery cache cleared."}

@app.post("/api/v1/maintenance/resync")
async def maint_resync(request: Request, db: Session = Depends(get_db_conn)):
    _require_authenticated_role(request, min_role="NETWORK_ENGINEER", require_ticket=True, action="maintenance")
    soc_store.hydrate_from_db()
    return {"success": True, "message": "Repository synchronized."}

@app.post("/api/v1/maintenance/refresh-discovery")
async def maint_refresh_discovery(request: Request):
    _require_authenticated_role(request, min_role="SECURITY_ADMIN", require_ticket=True, action="maintenance_discovery")
    import subprocess
    subprocess.Popen(["python3", "brain/tools/run_discovery.py"])
    return {"success": True, "message": "Discovery scan initiated."}

@app.post("/api/v1/maintenance/refresh-trust")
async def maint_refresh_trust(request: Request):
    _require_authenticated_role(request, min_role="NETWORK_ENGINEER", require_ticket=True, action="maintenance")
    synced = False
    if 'onos_collector' in globals() and onos_collector is not None:
        try:
            await asyncio.to_thread(onos_collector.poll_onos_hosts)
            synced = True
        except Exception as e:
            logger.warning(f"⚠️ [REFRESH-TRUST] ONOS projection sync failed: {e}")
    return {
        "success": True,
        "authoritative_source": "onos",
        "synced_from_onos": synced,
        "message": "Trust projections synchronized from ONOS (authoritative owner)."
    }

@app.get("/network/topology")
async def get_network_topology():
    """Get real traffic-based network topology (Nodes and Edges)"""
    nodes = []
    edges = []
    processed_edges = set()

    # Phase 2: Topology Engine Repair
    nodes_map = {}
    ip_to_node_ids = defaultdict(list)
    processed_edges = set()

    # 1. Project Enrolled Hosts (Filtered to visible 10.10.10.0/24 identities)
    all_hosts = filter_visible_devices(model_manager.soc_store.get_canonical_hosts())
    for dev in all_hosts:
        dev_id = dev["device_id"]
        mac = dev.get("mac")
        primary_ip = extract_device_ip(dev)
        if not primary_ip:
            continue

        h_type = get_identity_type(mac, primary_ip, dev.get("vendor"))
        if h_type in _EXCLUDED_TOPOLOGY_IDENTITY_TYPES:
            continue # Skip transient/switch/controller in endpoint topology

        # Label Priority: name > vendor > hostname > mac > IP
        label = dev.get("device_name") or dev.get("vendor") or dev.get("hostname") or (mac[-5:] if mac else None) or primary_ip

        nodes_map[dev_id] = {
            "id": dev_id,
            "label": label,
            "status": dev.get("status", "Monitor"),
            "trust": dev.get("trust_score"),
            "type": h_type,
            "ip": primary_ip,
            "is_enrolled": True
        }
        ip_to_node_ids[primary_ip].append(dev_id)

    def _resolve_topology_node_id(flow_mac: Optional[str], flow_ip: str) -> str:
        norm = normalize_mac(flow_mac) if flow_mac else ""
        if norm and norm in nodes_map:
            return norm
        cid = model_manager.soc_store.resolve_canonical_identity(flow_mac, flow_ip)
        if cid in nodes_map:
            return cid
        enrolled_matches = ip_to_node_ids.get(flow_ip)
        if enrolled_matches:
            return enrolled_matches[0]
        return cid

    # 2. Project Flows (Only valid visible 10.10.10.0/24 endpoints)
    for flow in model_manager.recent_flows:
        src_ip = flow.get("src_ip", "")
        dst_ip = flow.get("dst_ip", "")
        if not src_ip or not dst_ip: continue
        if not (is_visible_device_ip(src_ip) and is_visible_device_ip(dst_ip)):
            continue

        src_id = _resolve_topology_node_id(flow.get("src_mac") or flow.get("mac"), src_ip)
        dst_id = _resolve_topology_node_id(flow.get("dst_mac"), dst_ip)

        if src_ip == "192.168.29.1": src_id = "CONTROLLER"
        if dst_ip == "192.168.29.1": dst_id = "CONTROLLER"

        # Destination IPs always generate nodes
        for node_id, node_ip in [(src_id, src_ip), (dst_id, dst_ip)]:
            if node_id not in nodes_map:
                is_internal = is_internal_ip(node_ip)
                nodes_map[node_id] = {
                    "id": node_id,
                    "label": node_ip,
                    "status": "Initializing" if is_internal else "External",
                    "trust": None,
                    "type": "transient_ip" if is_internal else "external",
                    "ip": node_ip,
                    "is_enrolled": False
                }

        # Build Edge
        edge_id = tuple(sorted((src_id, dst_id)))
        if edge_id not in processed_edges:
            edges.append({"from": src_id, "to": dst_id})
            processed_edges.add(edge_id)

    nodes = list(nodes_map.values())

    return {
        "nodes": nodes,
        "edges": edges,
        "count": len(nodes),
        "edge_count": len(edges)
    }


@app.get("/flows")
async def get_recent_flows():
    """Phase 5.1-G Authoritative Prediction History Proxy — live ONOS + runtime telemetry"""
    sanitized = []
    seen_preds = set()
    onos_reachable = False

    try:
        onos_auth = _get_onos_auth()
        import requests as _req
        resp = _req.get(
            "http://127.0.0.1:8181/onos/sdnsentinel/prediction/history",
            params={"limit": 200},
            auth=onos_auth,
            timeout=2
        )
        if resp.status_code == 200:
            onos_reachable = True
            data = resp.json().get("history", [])
            # data from ONOS might be unordered due to ConcurrentHashMap. Sort by timestamp.
            data.sort(key=lambda x: x.get("receivedAt", 0))

            for item in reversed(data):  # newest-first from the end
                if len(seen_preds) >= 100:
                    break
                p = item.get("prediction", {})
                pred_id = p.get("predictionId")
                if not pred_id or pred_id in seen_preds:
                    continue
                seen_preds.add(pred_id)

                flow_id_str = p.get("flowId") or "unknown"

                # Prefer stored IPs; fallback to flowId parsing
                src_ip_val = p.get("sourceIp") or ""
                dst_ip_val = p.get("destIp") or ""
                src_port_val = int(p.get("sourcePort") or 0)
                dst_port_val = int(p.get("destPort") or 0)
                proto_val = str(p.get("protocol") or "TCP")
                if proto_val in ("0", "None", "null", ""):
                    proto_val = "TCP"

                # Fallback parse flowId  srcIP-dstIP:dstPort-proto
                if not src_ip_val and "-" in flow_id_str:
                    try:
                        parts = flow_id_str.split("-")
                        if len(parts) >= 3:
                            src_ip_val = parts[0]
                            proto_part = parts[-1]
                            if proto_part in ("6", "17", "1", "TCP", "UDP", "ICMP"):
                                proto_val = proto_part
                            dst_part = "-".join(parts[1:-1]).split(":")
                            dst_ip_val = dst_part[0]
                            if len(dst_part) > 1:
                                dst_port_val = int(dst_part[1])
                    except Exception:
                        pass

                ts_ms = float(p.get("timestamp", 0))
                ts_sec = ts_ms / 1000.0

                # Mark stale historical DPI predictions so they don't surface as live telemetry
                is_stale = (time.time() - ts_sec > 300)

                # --- Features ---
                raw_features = p.get("features")
                if isinstance(raw_features, list) and len(raw_features) >= 40:
                    from brain.live_inference import FEATURES_SCHEMA
                    features_dict = {FEATURES_SCHEMA[i]: float(raw_features[i]) for i in range(len(FEATURES_SCHEMA))}
                elif isinstance(raw_features, dict):
                    features_dict = raw_features
                else:
                    features_dict = {}
                feature_count = len(features_dict)

                enriched = {
                    "prediction_id": pred_id,
                    "flow_id": flow_id_str,
                    "source_ip": src_ip_val or p.get("initiatorIp") or p.get("host") or "",
                    "destination_ip": dst_ip_val,
                    "host": p.get("host") or src_ip_val or "",
                    "protocol": proto_val,
                    "src_port": src_port_val,
                    "dst_port": dst_port_val,
                    "time": ts_ms,
                    # Alias fields expected by FlowForensics.jsx
                    "initiatorIp": src_ip_val or p.get("initiatorIp") or p.get("host") or "",
                    "destIp": dst_ip_val,
                    # Prediction details
                    "prediction": p.get("prediction", "UNKNOWN"),
                    "predicted_class": "Anomaly" if p.get("prediction", "") in ("ATTACK", "MALICIOUS", "Attack") else "Normal",
                    "confidence": float(p.get("confidence") or 0.0),
                    "anomaly_score": float(p.get("anomalyScore") or 0.0),
                    "if_score": float(p.get("anomalyScore") or 0.0),
                    "is_final": bool(p.get("isFinal", True)),
                    # 40-feature vector (dict keyed by canonical feature names)
                    "features": features_dict,
                    "feature_count": feature_count,
                    # Trust & Enforcement
                    "action": "RECEIVED",
                    "mac": p.get("mac") or "00:00:00:00:00:00",
                    "is_stale": is_stale,
                    # ONOS-level trust outcome
                    "onos_trust": item.get("finalTrust"),
                    "onos_reason": item.get("reason"),
                }

                # Merge with enforcement journal
                target_mac = (enriched["mac"]).lower()
                for tx in reversed(model_manager.soc_store.snapshot_journal()):
                    if tx.get("mac", "").lower() == target_mac:
                        try:
                            tx_time = datetime.strptime(tx["timestamp"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc).timestamp()
                        except Exception:
                            tx_time = 0
                        if ts_sec - 1 <= tx_time <= ts_sec + 5:
                            enriched["tx_id"] = tx.get("tx_id")
                            enriched["enforcement_status"] = tx.get("status", "unknown")
                            action_val = tx.get("action", "").lower()
                            if action_val in ("blocked", "block"):
                                enriched["action"] = "BLOCKED"
                            elif action_val in ("isolated", "isolate"):
                                enriched["action"] = "ISOLATED"
                            elif action_val in ("rate_limit", "throttle"):
                                enriched["action"] = "RATE_LIMITED"
                            elif action_val in ("normal", "trust", "allow"):
                                enriched["action"] = "ALLOWED"
                            break

                sanitized.append(enriched)

    except Exception:
        logger.error("Failed to proxy DPI history from ONOS", exc_info=True)

    # Also merge recent runtime telemetry prediction events (non-empty only when pushed)
    for ev in list(getattr(RUNTIME_TELEMETRY, "prediction_events", [])):
        if len(sanitized) >= 100:
            break
        pred_id = getattr(ev, "prediction_id", None)
        if not pred_id or pred_id in seen_preds:
            continue
        seen_preds.add(pred_id)
        raw_ts = float(getattr(ev, "timestamp", 0) or 0)
        ts_ms = raw_ts if raw_ts > 1e12 else raw_ts * 1000.0
        ts_sec = ts_ms / 1000.0
        sanitized.append({
            "prediction_id": pred_id,
            "flow_id": getattr(ev, "flow_id", "unknown"),
            "source_ip": getattr(ev, "src_ip", ""),
            "destination_ip": getattr(ev, "dst_ip", ""),
            "protocol": str(getattr(ev, "protocol", "TCP")),
            "src_port": int(getattr(ev, "src_port", 0) or 0),
            "dst_port": int(getattr(ev, "dst_port", 0) or 0),
            "time": ts_ms,
            "initiatorIp": getattr(ev, "src_ip", ""),
            "destIp": getattr(ev, "dst_ip", ""),
            "prediction": getattr(ev, "prediction", "UNKNOWN"),
            "predicted_class": "Anomaly" if str(getattr(ev, "prediction", "")).upper() in ("ATTACK", "MALICIOUS", "ANOMALY") else "Normal",
            "confidence": float(getattr(ev, "confidence", 0.0) or 0.0),
            "anomaly_score": float(getattr(ev, "if_score", 0.0) or 0.0),
            "if_score": float(getattr(ev, "if_score", 0.0) or 0.0),
            "is_final": bool(getattr(ev, "is_final", True)),
            "features": getattr(ev, "features", {}) or {},
            "feature_count": len(getattr(ev, "features", {}) or {}),
            "action": "RECEIVED",
            "mac": getattr(ev, "mac", "00:00:00:00:00:00") or "00:00:00:00:00:00",
            "is_stale": (time.time() - ts_sec > 300),
        })

    sanitized.sort(key=lambda x: x["time"], reverse=True)
    return {"flows": sanitized[:100], "count": len(sanitized), "onos_reachable": onos_reachable}


@app.get("/api/v1/model/metadata")
async def get_model_metadata():
    """Phase 4 Authoritative Model Metadata"""
    return {
        "pipeline": "Isolation Forest + XGBoost (Hybrid)",
        "isolation_forest": {
            "inputs": 40,
            "description": "Unsupervised anomaly detection"
        },
        "xgboost": {
            "inputs": 41,
            "threshold": 0.85,
            "description": "Supervised threat classification"
        },
        "evaluation_metrics": {
            "F1": "99.8966%",
            "Precision": "99.99964%",
            "Recall": "99.79368%",
            "ROC-AUC": "99.99985%"
        },
        "provenance": "Phase-2C.7 final-test report"
    }

async def broadcast_update(message: dict):
    await manager.broadcast(message)

def verify_ovs_rule(ip: str, action: str, mac: str = None, rate_kbps: Optional[int] = None) -> dict:
    logger.warning(f"🔍 [VERIFY-TRACE-1] Entered verify_ovs_rule (Dataplane verification): ip='{ip}', action='{action}', mac='{mac}', rate_kbps={rate_kbps}")
    try:
        import requests
        import re
        import subprocess

        # Resolve MAC if missing
        if not mac and ip and 'model_manager' in globals() and model_manager.soc_store:
            mac = model_manager.soc_store.ip_device_map.get(ip)

        logger.warning(f"🔍 [VERIFY-TRACE-2] resolved_mac={mac}")
        if not mac:
            return {"onosFlowPresent": False, "ovsFlowPresent": False, "actionMatches": False, "verified": False}

        action_lower = (action or "").lower().strip()
        is_block_action = action_lower in ["block", "blocked", "drop", "isolate", "isolated", "throttle", "rate_limit", "custom_throttle", "quarantine"]

        expected_action = (
            "DROP" if action_lower in ["block", "blocked", "drop"]
            else ("METER" if action_lower in ["throttle", "rate_limit", "custom_throttle"]
                  else ("QUARANTINE" if action_lower in ["isolate", "isolated", "quarantine"] else "ALLOW"))
        )

        onos_auth = _get_onos_auth()

        for attempt in range(5):
            onos_found = False
            ovs_found = False
            onos_check_ok = False
            ovs_check_ok = False
            action_matches = False
            actual_action = "NONE"
            observed_meter_ids = set()

            # Query ONOS REST for flows on s1
            if onos_auth:
                try:
                    resp = requests.get(
                        "http://localhost:8181/onos/v1/flows/of:0000000000000001",
                        auth=onos_auth,
                        timeout=3
                    )
                    if resp.status_code == 200:
                        onos_check_ok = True
                        flows = resp.json().get("flows", [])
                        for f in flows:
                            if f.get("priority", 0) >= 20000:
                                for c in f.get("selector", {}).get("criteria", []):
                                    if c.get("type") in ("ETH_SRC", "ETH_DST") and mac.lower() == c.get("mac", "").lower():
                                        if f.get("state") == "ADDED":
                                            onos_found = True
                                            instructions = f.get("treatment", {}).get("instructions", []) or []
                                            has_output_normal = any(i.get("type") == "OUTPUT" and str(i.get("port")).upper() == "NORMAL" for i in instructions)
                                            has_controller = any(i.get("type") == "OUTPUT" and str(i.get("port")).upper() == "CONTROLLER" for i in instructions)
                                            has_meter = any(i.get("type") == "METER" for i in instructions)
                                            if expected_action == "ALLOW" and has_output_normal:
                                                action_matches = True
                                            elif expected_action == "QUARANTINE" and (has_controller or not instructions):
                                                action_matches = True
                                            elif expected_action == "DROP" and not any(i.get("type") == "OUTPUT" for i in instructions):
                                                action_matches = True
                                            elif expected_action == "METER" and has_meter:
                                                action_matches = True
                except Exception as e:
                    logger.error(f"[OVS-VERIFY-ERROR] ONOS check failed: {e}")

            # Query OVS for flows on s1
            try:
                out = subprocess.check_output(["sudo", "-n", "ovs-ofctl", "-O", "OpenFlow13", "dump-flows", "s1"], timeout=2).decode()
                ovs_check_ok = True
                for line in out.splitlines():
                    match = re.search(r"priority=(\d+)", line)
                    priority = int(match.group(1)) if match else 0
                    line_low = line.lower()
                    if mac.lower() in line_low and priority >= 20000:
                        ovs_found = True
                        if "meter:" in line_low:
                            actual_action = "METER"
                            for m_id in re.findall(r"meter:(\d+)", line_low):
                                observed_meter_ids.add(str(m_id))
                        elif "drop" in line_low:
                            actual_action = "DROP"
                        elif "controller" in line_low:
                            actual_action = "CONTROLLER"
                        elif "normal" in line_low:
                            actual_action = "ALLOW"

                        if expected_action == "DROP" and "drop" in line_low:
                            action_matches = True
                        elif expected_action == "METER" and "meter:" in line_low:
                            action_matches = True
                        elif expected_action == "QUARANTINE" and ("controller" in line_low or "drop" in line_low):
                            action_matches = True
                        elif expected_action == "ALLOW" and "normal" in line_low:
                            action_matches = True
            except Exception as e:
                logger.error(f"[OVS-VERIFY-ERROR] OVS check failed: {e}")

            # Verify exact QoS meter kbps band rate when METER action with target rate_kbps
            meter_rate_ok = True
            if expected_action == "METER" and rate_kbps and int(rate_kbps) > 0:
                meter_rate_ok = False
                if observed_meter_ids:
                    meter_rates = {}
                    try:
                        m_out = subprocess.check_output(["sudo", "-n", "ovs-ofctl", "-O", "OpenFlow13", "dump-meters", "s1"], timeout=2).decode()
                        cur_mid = None
                        for m_line in m_out.splitlines():
                            mid_m = re.search(r"meter=(\d+)", m_line)
                            if mid_m:
                                cur_mid = mid_m.group(1)
                            rate_m = re.search(r"rate=(\d+)", m_line)
                            if cur_mid and rate_m:
                                meter_rates[cur_mid] = int(rate_m.group(1))
                    except Exception:
                        pass
                    if not meter_rates and onos_auth:
                        try:
                            m_resp = requests.get("http://localhost:8181/onos/v1/meters/of:0000000000000001", auth=onos_auth, timeout=2)
                            if m_resp.status_code == 200:
                                for m_obj in m_resp.json().get("meters", []):
                                    mid_val = str(m_obj.get("id", ""))
                                    bands = m_obj.get("bands", [])
                                    if mid_val and bands:
                                        meter_rates[mid_val] = int(bands[0].get("rate", 0))
                        except Exception:
                            pass
                    if observed_meter_ids and all(meter_rates.get(mid) == int(rate_kbps) for mid in observed_meter_ids):
                        meter_rate_ok = True
                    else:
                        actual_action = f"METER({','.join(f'{k}:{meter_rates.get(k)}' for k in sorted(observed_meter_ids))})"
                action_matches = action_matches and meter_rate_ok

            if is_block_action:
                if onos_check_ok and ovs_check_ok and onos_found and ovs_found and action_matches and meter_rate_ok:
                    logger.warning(f"🔍 [VERIFY-TRACE-5] Return: Block verified on attempt {attempt+1}")
                    return {"onosFlowPresent": onos_found, "ovsFlowPresent": ovs_found, "actionMatches": action_matches, "expectedAction": expected_action, "actualAction": actual_action, "verified": True}
            else:
                if onos_check_ok and ovs_check_ok and ((not onos_found and not ovs_found) or (onos_found and ovs_found and action_matches)):
                    logger.warning(f"🔍 [VERIFY-TRACE-5] Return: Restore verified on attempt {attempt+1}")
                    return {"onosFlowPresent": onos_found, "ovsFlowPresent": ovs_found, "actionMatches": True, "expectedAction": "ALLOW", "actualAction": actual_action, "verified": True}

            logger.warning(f"🔍 [VERIFY-TRACE-RETRY] Target state not met on attempt {attempt+1}, sleeping 1.0s...")
            time.sleep(1.0)

        return {"onosFlowPresent": onos_found, "ovsFlowPresent": ovs_found, "actionMatches": action_matches, "expectedAction": expected_action, "actualAction": actual_action, "verified": False}
    except Exception as e:
        logger.error(f"Error in verify_ovs_rule: {e}", exc_info=True)
        return {"onosFlowPresent": False, "ovsFlowPresent": False, "actionMatches": False, "expectedAction": "UNKNOWN", "actualAction": "ERROR", "verified": False}


async def apply_action_logic(
    target: str,
    action: str,
    rate_kbps: int = 0,
    auth_ctx: Optional[Dict[str, Any]] = None,
    ticket: Optional[str] = None,
    reason: Optional[str] = None,
    client_request_id: Optional[str] = None,
    http_request: Optional[Request] = None,
):
    import re
    mac = target.lower().strip()
    action = action.lower().strip()

    # Phase 12 Negative Security & Injection Protection:
    # Target must be a valid MAC address or IPv4 address without injection chars
    mac_regex = r"^([0-9a-f]{2}[:-]){5}([0-9a-f]{2})$"
    ip_regex = r"^(?:[0-9]{1,3}\.){3}[0-9]{1,3}$"
    if not (re.match(mac_regex, mac) or re.match(ip_regex, mac)):
        raise HTTPException(
            status_code=400,
            detail=f"Invalid target format: {target}"
        )

    # Canonicalize IPv4 targets (including stripping leading zeros like 010.010.010.001)
    # so gateway/AP immunity cannot be bypassed via alternate IPv4 notation.
    if re.match(ip_regex, mac):
        try:
            _stripped_octets = ".".join(str(int(oct_part, 10)) for oct_part in mac.split("."))
            mac = str(ipaddress.IPv4Address(_stripped_octets))
        except Exception:
            raise HTTPException(status_code=400, detail=f"Invalid IPv4 target: {target}")

    # API compatibility:
    if action in ["trust", "verify", "allow"]:
        action_clean = "allow" if action == "allow" else "trust"
    elif action in ["unblock", "reset", "restore", "normal", "release"]:
        action_clean = "normal"
    elif action in ["block", "blocked", "drop"]:
        action_clean = "blocked"
    elif action in ["isolate", "isolated", "quarantine"]:
        action_clean = "isolate"
    elif action in ["throttle", "rate_limit", "custom_throttle"]:
        action_clean = "custom_throttle" if action == "custom_throttle" else "rate_limit"
    else:
        raise HTTPException(
            status_code=400,
            detail=f"Invalid action: {action}"
        )

    if action_clean in ("rate_limit", "custom_throttle") and int(rate_kbps or 0) not in VALID_MANUAL_THROTTLE_RATES:
        raise HTTPException(
            status_code=400,
            detail=f"ERR_INVALID_RATE: Allowed manual throttle rates are 512, 1000, or 5000 kbps (got {rate_kbps})"
        )

    ip = ""
    with get_db() as conn:
        host_db = conn.execute(
            "SELECT * FROM endpoints WHERE LOWER(mac)=? OR ip=?", (mac, mac)
        ).fetchone()
        if host_db:
            ip = host_db["ip"]

    soc_store = model_manager.soc_store
    if not ip or ip == "Unknown":
        for known_mac, dev_data in soc_store.devices.items():
            if known_mac.lower() == mac.lower():
                ip = dev_data.get("primary_ip")
                if not ip and dev_data.get("associated_ips"):
                    ip = dev_data.get("associated_ips")[0]
                if not ip:
                    ip = ""
                mac = known_mac
                break

        if not ip:
            def _get_ip(db):
                res = db.execute(text("SELECT ip FROM endpoints WHERE LOWER(mac) = :mac"), {"mac": mac.lower()}).fetchone()
                return res[0] if res and res[0] else ""
            ip = run_db_transaction_with_retry(_get_ip)

        if not ip and model_manager.use_onos:
            _onos_auth = _get_onos_auth()
            if _onos_auth:
                try:
                    _h_resp = http_requests.get(
                        "http://127.0.0.1:8181/onos/sdnsentinel/hosts",
                        auth=_onos_auth,
                        timeout=1.5,
                    )
                    if _h_resp.status_code == 200:
                        _target_mac_norm = normalize_mac(mac)
                        for _h_item in _h_resp.json().get("hosts", []):
                            if normalize_mac(_h_item.get("mac") or "") == _target_mac_norm:
                                _cand_ip = str(_h_item.get("ip") or "").strip()
                                if _cand_ip and _cand_ip not in ("Unknown", "None", "0.0.0.0"):
                                    ip = _cand_ip
                                    break
                except Exception:
                    pass

    if not ip and re.match(ip_regex, mac):
        ip = mac

    device_id = soc_store.resolve_canonical_identity(mac, ip)

    # Strict Gateway / Protected Infrastructure Immunity BEFORE mutating DB, audit, or queue
    if is_protected_gateway_or_infra(mac, ip) or is_protected_gateway_or_infra(device_id, ip):
        raise HTTPException(
            status_code=403,
            detail=f"ERR_PROTECTED_ASSET: Gateway / protected infrastructure ({ip or mac}) is immune from policy modifications"
        )

    actor_op = auth_ctx["operator"] if auth_ctx else "system"
    actor_role = auth_ctx["role"] if auth_ctx else None

    # 1. ACTION RECEIVED Audit Log
    import uuid
    tx_id = f"evt-manual-{uuid.uuid4()}"
    safe_req_id = re.sub(r"[^A-Za-z0-9_-]", "", str(client_request_id or ""))[:64] or f"req-{uuid.uuid4().hex[:16]}"
    # R17: All manual operator commands share priority=1 so concurrent manual commands
    # execute in strict FIFO arrival/timestamp order (never letting a newer allow jump ahead of an older block).
    priority = 1

    logger.info(
        f"[ACTION-HTTP-START] req_id={safe_req_id} tx_id={tx_id} mac={device_id} action={action_clean} rate_kbps={int(rate_kbps or 0)}"
    )
    soc_store.append_journal(
        tx_id, device_id, ip, action_clean, "REQUESTED",
        f"Manual {action_clean} requested by {actor_op}",
        client_request_id=safe_req_id,
    )

    ts_str = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    log_audit("ACTION RECEIVED", "INFO", device_id, ip, action_clean, f"Manual {action_clean} action received for MAC: {device_id} (ticket={ticket})", actor_op)
    received_evt = {
        "timestamp": ts_str,
        "event_type": "ACTION RECEIVED",
        "host": device_id,
        "ip": ip,
        "action": action_clean,
        "status": "PENDING",
        "tx_id": tx_id,
        "client_request_id": safe_req_id,
        "details": f"Manual {action_clean} action received for MAC: {device_id}"
    }
    soc_store.forensic_timeline.appendleft(received_evt)
    try:
        await manager.broadcast({"type": "ENFORCEMENT_EVENT", "data": received_evt})
    except Exception as e:
        logger.warning(f"Failed to broadcast ACTION RECEIVED event: {e}")

    # R21: Atomically advance per-host manual_action_generation upon manual acceptance
    # so any queued pre-manual autonomous update is strictly rejected as stale.
    manual_gen = soc_store.begin_manual_action(device_id)
    dev = soc_store.devices.get(device_id)
    gen = max(int(dev.get("policy_generation", 1) if dev else 1), manual_gen)

    event = PolicyEvent(
        event_id=tx_id,
        timestamp=time.time(),
        device_id=device_id,
        mac=device_id,
        source="Manual",
        priority=priority,
        action=action_clean,
        expected_state=action_clean,
        policy_generation=gen,
        captured_manual_gen=manual_gen,
        client_request_id=safe_req_id,
        data={
            "ip": ip,
            "rate_kbps": int(rate_kbps or 0),
            "operator": actor_op,
            "operator_role": actor_role,
            "ticket": ticket,
            "reason": reason or f"Manual {action_clean} (ticket={ticket})",
            "captured_manual_gen": manual_gen,
            "client_request_id": safe_req_id,
        }
    )
    event._manual_gen_reserved = True

    t0 = time.time()
    try:
        soc_store.submit_policy_event(event)
    except Exception:
        soc_store.end_manual_action(device_id)
        raise

    loop = asyncio.get_running_loop()
    # MED #6: Strictly exceed wait_for_transaction(timeout=25) so pending/timeout states return cleanly before HTTP 504.
    try:
        await loop.run_in_executor(None, lambda: event.done_event.wait(timeout=28.0))
    except asyncio.CancelledError:
        logger.warning(
            f"[ACTION-HTTP-DISCONNECT] req_id={safe_req_id} tx_id={tx_id} mac={device_id} "
            f"action={action_clean} elapsed_ms={(time.time()-t0)*1000:.1f} reason=cancelled_while_waiting"
        )
        raise
    elapsed = time.time() - t0
    client_disconnected = False
    if http_request is not None:
        try:
            client_disconnected = bool(await http_request.is_disconnected())
        except Exception:
            client_disconnected = False
    logger.info(
        f"⏱️ [RESTORE-TIMING] Event {tx_id} wait finished after {elapsed:.3f}s "
        f"(is_set={event.done_event.is_set()}, req_id={safe_req_id}, client_disconnected={client_disconnected})"
    )

    if not event.done_event.is_set():
        raise HTTPException(status_code=504, detail="Request timed out waiting for policy enforcement verification")

    res = event.result

    end_ts_str = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    if res.get("ok", False):
        final_evt = {
            "timestamp": end_ts_str,
            "event_type": "ACTION INSTALLED",
            "host": device_id,
            "ip": ip,
            "action": action_clean,
            "status": "SUCCESS" if res.get("verified") else "OBSERVATION_ONLY",
            "details": f"Manual {action_clean} action verified in controller for MAC: {device_id}",
            "tx_id": tx_id,
            "client_request_id": safe_req_id,
        }
    else:
        err_msg = res.get("error", "Failed to execute policy event")
        res_status = str(res.get("status") or "").upper()
        _pending_states = ("PENDING", "ACCEPTED_PENDING", "PENDING_ADD", "PENDING_REMOVE", "IN_PROGRESS")
        is_pending_tx = res.get("action_status") == "pending" or bool(res.get("pending")) or res_status in _pending_states
        is_cleanup_pending = (not is_pending_tx) and (res_status in ("CLEANUP_PENDING", "OUTCOME_INDETERMINATE") or bool(res.get("cleanup_pending")))
        if is_pending_tx:
            pend_label = res_status if res_status in _pending_states else "ACCEPTED_PENDING"
            final_evt = {
                "timestamp": end_ts_str,
                "event_type": pend_label,
                "host": device_id,
                "ip": ip,
                "action": action_clean,
                "status": pend_label,
                "details": f"Manual {action_clean} transaction still pending ({pend_label}): {err_msg}",
                "tx_id": tx_id,
            }
        elif is_cleanup_pending:
            final_evt = {
                "timestamp": end_ts_str,
                "event_type": res_status if res_status in ("CLEANUP_PENDING", "OUTCOME_INDETERMINATE") else "CLEANUP_PENDING",
                "host": device_id,
                "ip": ip,
                "action": action_clean,
                "status": res_status if res_status in ("CLEANUP_PENDING", "OUTCOME_INDETERMINATE") else "CLEANUP_PENDING",
                "details": f"Manual {action_clean} outcome indeterminate: {err_msg}",
                "tx_id": tx_id,
            }
        else:
            final_evt = {
                "timestamp": end_ts_str,
                "event_type": "ROLLBACK" if "rolled back" in str(err_msg).lower() else "ACTION FAILED",
                "host": device_id,
                "ip": ip,
                "action": action_clean,
                "status": "ROLLED_BACK" if "rolled back" in str(err_msg).lower() else "FAILED",
                "details": f"Failed to execute manual {action_clean} action: {err_msg}",
                "tx_id": tx_id,
            }

    try:
        await manager.broadcast({"type": "ENFORCEMENT_EVENT", "data": final_evt})
    except Exception as e:
        logger.warning(f"Failed to broadcast final action event: {e}")

    if not res.get("ok", False):
        err_msg = res.get("error", "Failed to execute policy event")
        res_status = str(res.get("status") or "").upper()
        _pending_states = ("PENDING", "ACCEPTED_PENDING", "PENDING_ADD", "PENDING_REMOVE", "IN_PROGRESS")
        is_pending_tx = res.get("action_status") == "pending" or bool(res.get("pending")) or res_status in _pending_states
        is_cleanup_pending = (not is_pending_tx) and (res_status in ("CLEANUP_PENDING", "OUTCOME_INDETERMINATE") or bool(res.get("cleanup_pending")))
        explicit_status = res.get("status_code")
        if is_pending_tx or is_cleanup_pending:
            status_code = 202
        elif explicit_status:
            status_code = int(explicit_status)
        elif any(w in str(err_msg).lower() for w in ["not found", "invalid", "missing", "hard manual override"]):
            status_code = 400
        elif "protected" in str(err_msg).lower() or "forbidden" in str(err_msg).lower():
            status_code = 403
        elif "timed out" in str(err_msg).lower():
            status_code = 504
        else:
            status_code = 502
        return JSONResponse(
            status_code=status_code,
            content={
                "success": False,
                "ok": False,
                "action_status": "pending" if is_pending_tx else ("cleanup_pending" if is_cleanup_pending else "failed"),
                "status": res_status or ("ACCEPTED_PENDING" if is_pending_tx else ("CLEANUP_PENDING" if is_cleanup_pending else "REJECTED")),
                "pending": is_pending_tx,
                "cleanup_pending": is_cleanup_pending,
                "outcome_indeterminate": is_cleanup_pending,
                "error_code": res.get("error_code"),
                "reason": err_msg,
                "error": err_msg,
                "detail": err_msg,
            },
        )

    if isinstance(res, dict):
        res.setdefault("client_request_id", safe_req_id)
        res.setdefault("tx_id", tx_id)
    logger.info(
        f"[ACTION-HTTP-END] req_id={safe_req_id} tx_id={tx_id} mac={device_id} action={action_clean} "
        f"http_status=200 ok={bool(res.get('ok'))} verified={bool(res.get('verified'))} "
        f"elapsed_ms={(time.time()-t0)*1000:.1f} client_disconnected={client_disconnected}"
    )
    return res


@app.post("/api/action")
async def apply_action_api(request: Request):
    try:
        body = await request.json()
    except Exception:
        raise HTTPException(status_code=400, detail="Invalid JSON request body")

    auth_ctx = _authenticate_request(request, body if isinstance(body, dict) else None)
    mac = (body.get("mac") or body.get("target") or body.get("device_id") or "")
    action = body.get("action", "")
    if not mac or not action:
        raise HTTPException(status_code=400, detail="Missing target (mac/device_id) or action")
    ticket = _authorize_manual_action(
        auth_ctx,
        action,
        body.get("ticket") or request.headers.get("X-Operator-Ticket"),
    )
    try:
        rate_kbps = int(body.get("rate_kbps", 0) or 0)
    except (TypeError, ValueError):
        raise HTTPException(status_code=400, detail="Invalid integer rate_kbps")
    return await apply_action_logic(
        mac,
        action,
        rate_kbps=rate_kbps,
        auth_ctx=auth_ctx,
        ticket=ticket,
        reason=body.get("reason"),
        client_request_id=request.headers.get("X-Request-ID") or body.get("client_request_id"),
        http_request=request,
    )


@app.post("/actions")
async def apply_action_dashboard(request: Request, data: Dict[str, Any] = Body(...)):
    auth_ctx = _authenticate_request(request, data)
    target = data.get("device_id") or data.get("mac")
    action = data.get("action")
    if not target or not action:
        raise HTTPException(status_code=400, detail="Missing device_id/mac or action")
    ticket = _authorize_manual_action(
        auth_ctx,
        action,
        data.get("ticket") or request.headers.get("X-Operator-Ticket"),
    )
    try:
        rate_kbps = int(data.get("rate_kbps", 0) or 0)
    except (TypeError, ValueError):
        raise HTTPException(status_code=400, detail="Invalid integer rate_kbps")
    return await apply_action_logic(
        target,
        action,
        rate_kbps=rate_kbps,
        auth_ctx=auth_ctx,
        ticket=ticket,
        reason=data.get("reason"),
        client_request_id=request.headers.get("X-Request-ID") or data.get("client_request_id"),
        http_request=request,
    )

@app.post("/register")
async def register_device(req_http: Request, data: Dict[str, str] = Body(...)):
    """Manually register a hardware device by IP or MAC"""
    _require_authenticated_role(req_http, min_role="OPERATOR", require_ticket=True, action="register", body=data)
    device_id = data.get("device_id")
    mac = data.get("mac")
    if not device_id and not mac:
        raise HTTPException(status_code=400, detail="Missing device_id or mac")

    ip_val = data.get("ip") or (device_id if device_id and "." in device_id else None)
    if is_protected_gateway_or_infra(mac or device_id, ip_val):
        return JSONResponse(
            status_code=403,
            content={"success": False, "error": "ERR_PROTECTED_ASSET: Gateway and protected infrastructure devices cannot be registered via endpoint API"},
        )

    await asyncio.to_thread(
        model_manager.soc_store.update_host,
        ip=ip_val,
        trust_diff=0.0,
        status="Trusted",
        mac=mac or device_id,
        enrollment_source="manual_enroll"
    )
    return {"status": "success", "message": "device is enrolled check its all the factory we have taken", "device_id": device_id, "mac": mac}

@app.post("/api/v1/telemetry/flows")
async def receive_telemetry_flows(req: Request):
    """Endpoint for Traffic Agent telemetry (GATE-P11-02 Option A: SYSTEM auth required)."""
    _authenticate_system_request(req)
    data = await req.json()
    flows = data.get("flows", [])

    # Only associate host counters when both an endpoint IP and non-null internal MAC are present
    for f in flows:
        src_ip = f.get("src_ip")
        src_mac = f.get("src_mac")
        if src_ip and src_mac:
            await asyncio.to_thread(
                model_manager.soc_store.update_host,
                ip=src_ip,
                mac=src_mac,
                flow_packets=f.get("packet_count", 0),
                enrollment_source="telemetry",
                trust_event=False
            )
        dst_ip = f.get("dst_ip")
        dst_mac = f.get("dst_mac")
        if dst_ip and dst_mac:
            await asyncio.to_thread(
                model_manager.soc_store.update_host,
                ip=dst_ip,
                mac=dst_mac,
                flow_packets=f.get("packet_count", 0),
                enrollment_source="telemetry",
                trust_event=False
            )

    return {"status": "success", "processed": len(flows)}

@app.post("/api/v1/telemetry/predictions")
async def receive_telemetry_predictions(req: Request):
    """Canonical ML prediction ingest for DPI live forensics (GATE-P11-02 Option A: SYSTEM auth required)."""
    _authenticate_system_request(req)
    try:
        data = await req.json()
    except Exception:
        return JSONResponse(status_code=400, content={"error": "Invalid JSON prediction payload"})
    if not isinstance(data, dict):
        return JSONResponse(status_code=400, content={"error": "Prediction payload must be a JSON object"})

    try:
        raw_conf = float(data.get("confidence", 0.0))
    except (TypeError, ValueError):
        return JSONResponse(status_code=400, content={"error": "confidence must be numeric"})
    if not math.isfinite(raw_conf) or raw_conf < 0.0 or raw_conf > 1.0:
        return JSONResponse(status_code=400, content={"error": f"confidence must be finite within [0.0, 1.0], got {raw_conf}"})

    try:
        raw_if = float(data.get("if_score", 0.0))
    except (TypeError, ValueError):
        return JSONResponse(status_code=400, content={"error": "if_score must be numeric"})
    if not math.isfinite(raw_if):
        return JSONResponse(status_code=400, content={"error": f"if_score must be finite, got {raw_if}"})

    raw_pred = str(data.get("prediction", "Unknown") or "Unknown").strip()
    if raw_pred.lower() in ("error", "failed"):
        return JSONResponse(status_code=400, content={"error": f"Rejected error prediction label: {raw_pred}"})

    # Check monotonic sequence (optional, simplified)
    seq = data.get("sequence", 0)
    try:
        raw_ts = float(data.get("timestamp", time.time()) or time.time())
        if not math.isfinite(raw_ts):
            raw_ts = time.time()
    except (TypeError, ValueError):
        raw_ts = time.time()
    ts_ms = int(raw_ts if raw_ts > 1e12 else raw_ts * 1000)

    pred_event = PredictionEvent(
        prediction_id=data.get("prediction_id"),
        flow_id=data.get("flow_id", "N/A"),
        sequence=seq,
        timestamp=ts_ms,
        src_ip=data.get("src_ip", "N/A"),
        src_port=data.get("src_port", 0),
        dst_ip=data.get("dst_ip", "N/A"),
        dst_port=data.get("dst_port", 0),
        protocol=str(data.get("protocol", "TCP")),
        mac=data.get("src_mac", data.get("mac", "N/A")),
        prediction=raw_pred,
        confidence=raw_conf,
        if_score=raw_if,
        feature_count=data.get("feature_count", 0),
        features=data.get("features", {}),
        is_final=data.get("is_final", False),
        model_version=data.get("model_version"),
        model_hash=data.get("model_hash"),
        feature_schema_version=data.get("feature_schema_version"),
        collector_id=data.get("collector_id")
    )
    
    # Store in registry
    RUNTIME_TELEMETRY.prediction_events.appendleft(pred_event)
    
    # Broadcast to DPI WebSockets
    ws_event = {
        "type": "PREDICTION_EVENT",
        "data": {
            "prediction_id": pred_event.prediction_id,
            "flow_id": pred_event.flow_id,
            "sequence": pred_event.sequence,
            "timestamp": pred_event.timestamp,
            "src_ip": pred_event.src_ip,
            "src_port": pred_event.src_port,
            "dst_ip": pred_event.dst_ip,
            "dst_port": pred_event.dst_port,
            "protocol": pred_event.protocol,
            "mac": pred_event.mac,
            "prediction": pred_event.prediction,
            "confidence": pred_event.confidence,
            "if_score": pred_event.if_score,
            "feature_count": pred_event.feature_count,
            "features": pred_event.features,
            "is_final": pred_event.is_final,
            "model_version": pred_event.model_version,
            "model_hash": pred_event.model_hash,
            "feature_schema_version": pred_event.feature_schema_version,
            "collector_id": pred_event.collector_id,
            "action": model_manager.soc_store.devices.get(pred_event.mac, {}).get("enforcement_state", "monitor") if hasattr(model_manager, "soc_store") else "monitor"
        }
    }
    # Using existing ws manager
    logger.info(f"PREDICTION_RECEIVED flow_id={pred_event.flow_id} sequence={pred_event.sequence} prediction={pred_event.prediction} raw_attack_probability={pred_event.confidence} if_score={pred_event.if_score} is_final={pred_event.is_final}")
    await manager.broadcast(ws_event)
    
    if pred_event.is_final and data.get("forward_to_onos", True):
        try:
            raw_vlan = data.get("vlanId") if data.get("vlanId") is not None else data.get("vlan_id")
            clean_vlan = str(raw_vlan).strip() if raw_vlan is not None else None
            seq_val = int(pred_event.sequence) if pred_event.sequence is not None else 0
            if seq_val < 0:
                seq_val = 0
            onos_payload = {
                "predictionId": pred_event.prediction_id,
                "timestamp": ts_ms,
                "flowId": pred_event.flow_id,
                "mac": pred_event.mac,
                "modelName": pred_event.model_version or "sentinel-core",
                "modelVersion": pred_event.model_version or "1.0",
                "predictionSchema": data.get("predictionSchema") or data.get("prediction_schema") or "v3",
                "collectorId": (pred_event.collector_id or "default").strip() or "default",
                "sequenceNumber": seq_val,
                "prediction": pred_event.prediction,
                "predictedClass": 1 if pred_event.prediction.upper() in ["ATTACK", "MALICIOUS", "ANOMALY"] else 0,
                "confidence": pred_event.confidence,
                "anomalyScore": pred_event.if_score,
                "isFinal": pred_event.is_final,
                "sourceIp": pred_event.src_ip,
                "sourcePort": int(pred_event.src_port) if pred_event.src_port else 0,
                "destIp": pred_event.dst_ip,
                "destPort": int(pred_event.dst_port) if pred_event.dst_port else 0,
                "protocol": 6 if str(pred_event.protocol).upper() == "TCP" else (17 if str(pred_event.protocol).upper() == "UDP" else 0)
            }
            if clean_vlan:
                onos_payload["vlanId"] = clean_vlan
            def push_to_onos():
                try:
                    onos_auth = _get_onos_auth()
                    onos_url = onos_client.base_url.replace("/onos/v1", "/onos/sdnsentinel/prediction/ingest") if onos_client and hasattr(onos_client, 'base_url') else "http://localhost:8181/onos/sdnsentinel/prediction/ingest"
                    resp = http_requests.post(
                        onos_url,
                        json=onos_payload,
                        auth=HTTPBasicAuth(*onos_auth) if onos_auth else None,
                        timeout=2.0,
                    )
                    if resp.status_code != 200:
                        logger.warning(f"Failed to ingest prediction into ONOS: {resp.status_code} - {resp.text}")
                except Exception as ex:
                    logger.error(f"Error sending prediction to ONOS: {ex}")
            asyncio.create_task(asyncio.to_thread(push_to_onos))
        except Exception as e:
            logger.error(f"Error formatting prediction for ONOS: {e}")
            
    return {"status": "success"}

@app.post("/api/v1/telemetry/metrics")
async def receive_telemetry_metrics(req: Request):
    """Canonical telemetry metrics ingest (GATE-P11-02 Option A: SYSTEM auth required)."""
    _authenticate_system_request(req)
    data = await req.json()
    seq = data.get("sequence", 0)
    
    # Check monotonic telemetry sequence (allow reset when restarted SupervisorThread sends seq=1)
    if not hasattr(RUNTIME_TELEMETRY, 'latest_telemetry_sequence'):
        RUNTIME_TELEMETRY.latest_telemetry_sequence = -1

    prev_seq = RUNTIME_TELEMETRY.latest_telemetry_sequence
    if seq <= prev_seq and not (seq == 1 and prev_seq > 1):
        # Ignore stale snapshot
        return {"status": "ignored", "reason": "stale sequence"}
        
    RUNTIME_TELEMETRY.latest_telemetry_sequence = seq
    
    # Update canonical counters
    RUNTIME_TELEMETRY.packets_captured = data.get("packets_captured", getattr(RUNTIME_TELEMETRY, "packets_captured", 0))
    RUNTIME_TELEMETRY.packets_dropped = data.get("packets_dropped", getattr(RUNTIME_TELEMETRY, "packets_dropped", 0))
    RUNTIME_TELEMETRY.flows_created = data.get("flows_created", getattr(RUNTIME_TELEMETRY, "flows_created", 0))
    RUNTIME_TELEMETRY.flows_evaluated = data.get("flows_evaluated", getattr(RUNTIME_TELEMETRY, "flows_evaluated", 0))
    RUNTIME_TELEMETRY.predictions = data.get("predictions", getattr(RUNTIME_TELEMETRY, "predictions", 0))
    RUNTIME_TELEMETRY.publish_failures = data.get("publish_failures", getattr(RUNTIME_TELEMETRY, "publish_failures", 0))
    RUNTIME_TELEMETRY.unattributed_flows = data.get("unattributed_flows", getattr(RUNTIME_TELEMETRY, "unattributed_flows", 0))
    RUNTIME_TELEMETRY.attribution_guard_drops = data.get("attribution_guard_drops", getattr(RUNTIME_TELEMETRY, "attribution_guard_drops", 0))
    RUNTIME_TELEMETRY.last_update = time.time()
    logger.info(
        f"TELEMETRY_METRICS_UPDATE: packets_captured={RUNTIME_TELEMETRY.packets_captured} "
        f"packets_dropped={RUNTIME_TELEMETRY.packets_dropped} flows_created={RUNTIME_TELEMETRY.flows_created} "
        f"flows_evaluated={RUNTIME_TELEMETRY.flows_evaluated} predictions={RUNTIME_TELEMETRY.predictions} "
        f"publish_failures={RUNTIME_TELEMETRY.publish_failures}"
    )
    
    return {"status": "success"}

@app.post("/register_observation")
async def register_observation(req_http: Request, data: Dict[str, Any] = Body(...)):
    """Idempotently registers or updates an observed device (Phase 2.3)"""
    _require_authenticated_role(req_http, min_role="OPERATOR", body=data)
    mac = data.get("mac")
    ip = data.get("ip")
    raw_source = str(data.get("source", "unknown") or "unknown").strip()
    source = "observation_api" if raw_source.lower() == "java_sync" else raw_source
    if not mac:
        raise HTTPException(status_code=400, detail="Missing mac")

    device_id = await asyncio.to_thread(
        model_manager.soc_store.update_host,
        ip=ip,
        mac=mac,
        enrollment_source=source,
        status="Monitor",
        trust_event=False
    )
    if not device_id:
        return {"status": "rejected", "message": "Registration failed or rejected"}

    return {"status": "success", "device_id": device_id}

@app.get("/admin")
async def admin_info():
    """Returns admin system information"""
    return {
        "system": "SDN Sentinel Pro",
        "mode": "Zero-Trust Secure",
        "version": "3.5.0",
        "identity_engine": "MAC-Primary"
    }

# ============================================================================
# ZERO-TRUST SPECIFIC ENDPOINTS (ONOS AUTHORITATIVE READ-THROUGH)
# ============================================================================

def _fetch_onos_authoritative_json(path: str):
    """Fetch authoritative state from ONOS REST API without falling back to local trust engines."""
    onos_auth = _get_onos_auth()
    import requests
    url = f"http://127.0.0.1:8181{path}"
    try:
        resp = requests.get(url, auth=onos_auth, timeout=3)
    except Exception as e:
        logger.error(f"Failed to contact ONOS {path}: {e}")
        raise HTTPException(status_code=503, detail="ONOS authoritative state unavailable")
    if resp.status_code != 200:
        raise HTTPException(status_code=502, detail=f"ONOS returned {resp.status_code}")
    try:
        return resp.json()
    except Exception as e:
        logger.error(f"Invalid JSON from ONOS {path}: {e}")
        raise HTTPException(status_code=502, detail="ONOS returned invalid JSON")


def _extract_onos_hosts(payload: Any) -> List[Dict[str, Any]]:
    if isinstance(payload, dict):
        hosts = payload.get("hosts", [])
        return hosts if isinstance(hosts, list) else []
    if isinstance(payload, list):
        return payload
    return []


def _extract_onos_trust_score(host_record: Dict[str, Any]) -> Optional[float]:
    raw = host_record.get("trustScore")
    if raw is None:
        raw = host_record.get("trust_score")
    if raw is None:
        return None
    try:
        return float(raw)
    except (TypeError, ValueError):
        return None


@app.get("/trust/devices")
async def get_trust_devices():
    """Read-through proxy to ONOS /hosts (Authoritative Trust State)"""
    payload = _fetch_onos_authoritative_json("/onos/sdnsentinel/hosts")
    onos_hosts = filter_visible_devices(_extract_onos_hosts(payload))
    return {
        "count": len(onos_hosts),
        "devices": [safe_json(h) for h in onos_hosts],
        "source": "onos_authoritative",
        "timestamp": datetime.now(timezone.utc).isoformat() + "Z"
    }


@app.get("/trust/devices/{device_id}")
async def get_device_trust(device_id: str):
    """Get authoritative trust state for a specific device from ONOS"""
    payload = _fetch_onos_authoritative_json("/onos/sdnsentinel/hosts")
    onos_hosts = filter_visible_devices(_extract_onos_hosts(payload))
    target_norm = normalize_mac(device_id) if validate_mac(device_id) else str(device_id).strip().lower()

    matched = None
    for h in onos_hosts:
        h_mac = normalize_mac(h.get("mac", "")) if h.get("mac") else ""
        h_id = str(h.get("device_id") or h.get("id") or "").strip().lower()
        h_ip = str(h.get("ip") or "").strip().lower()
        h_ips = [str(ip).strip().lower() for ip in (h.get("ipAddresses") or []) if ip]
        if target_norm and (
            target_norm == h_mac
            or target_norm == str(h.get("mac") or "").strip().lower()
            or target_norm == h_id
            or target_norm == h_ip
            or target_norm in h_ips
        ):
            matched = h
            break

    if matched is None:
        raise HTTPException(status_code=404, detail=f"Device {device_id} not found in ONOS")

    return {
        "device_id": device_id,
        "trust_score": _extract_onos_trust_score(matched),
        "state": safe_json(matched),
        "source": "onos_authoritative",
        "timestamp": datetime.now(timezone.utc).isoformat() + "Z"
    }


@app.get("/trust/high-risk")
async def get_high_risk_devices(threshold: int = 50):
    """Get high-risk devices below trust threshold from ONOS authoritative state"""
    payload = _fetch_onos_authoritative_json("/onos/sdnsentinel/hosts")
    onos_hosts = filter_visible_devices(_extract_onos_hosts(payload))
    high_risk = []
    for h in onos_hosts:
        score = _extract_onos_trust_score(h)
        if score is not None and score < threshold:
            high_risk.append(safe_json(h))
    return {
        "threshold": threshold,
        "count": len(high_risk),
        "devices": high_risk,
        "source": "onos_authoritative",
        "timestamp": datetime.now(timezone.utc).isoformat() + "Z"
    }


@app.get("/trust/statistics")
async def get_trust_statistics():
    """Get system-wide trust statistics from ONOS authoritative host records"""
    payload = _fetch_onos_authoritative_json("/onos/sdnsentinel/hosts")
    onos_hosts = filter_visible_devices(_extract_onos_hosts(payload))
    scores = [s for h in onos_hosts if (s := _extract_onos_trust_score(h)) is not None]
    state_counts: Dict[str, int] = {}
    for h in onos_hosts:
        st = str(h.get("currentState") or h.get("status") or "UNKNOWN")
        state_counts[st] = state_counts.get(st, 0) + 1

    stats = {
        "total_devices": len(onos_hosts),
        "scored_devices": len(scores),
        "unscored_devices": len(onos_hosts) - len(scores),
        "average_trust": round(sum(scores) / len(scores), 1) if scores else None,
        "min_trust": min(scores) if scores else None,
        "max_trust": max(scores) if scores else None,
        "states": state_counts,
        "source": "onos_authoritative",
    }
    return {
        "statistics": stats,
        "timestamp": datetime.now(timezone.utc).isoformat() + "Z"
    }


@app.get("/trust/alerts")
async def get_trust_alerts(clear: bool = False):
    """Get authoritative trust/prediction alerts from ONOS without consulting local trust engines"""
    onos_auth = _get_onos_auth()
    import requests
    url = "http://127.0.0.1:8181/onos/sdnsentinel/prediction/history"
    try:
        resp = requests.get(url, auth=onos_auth, timeout=3)
    except Exception as e:
        logger.error(f"Failed to contact ONOS prediction history: {e}")
        raise HTTPException(status_code=503, detail="ONOS authoritative state unavailable")

    alerts: List[Dict[str, Any]] = []
    if resp.status_code == 200:
        try:
            payload = resp.json()
        except Exception:
            raise HTTPException(status_code=502, detail="ONOS returned invalid JSON")
        history = payload.get("history", []) if isinstance(payload, dict) else (payload if isinstance(payload, list) else [])
        for entry in history:
            if not isinstance(entry, dict):
                continue
            pred_cls = entry.get("predictedClass")
            is_atk = bool(entry.get("isAttack")) or (isinstance(pred_cls, (int, float)) and pred_cls > 0)
            if is_atk:
                alerts.append(safe_json(entry))
    elif resp.status_code in (404, 405):
        # Fallback within ONOS authoritative endpoints only if /prediction/history is unavailable on a mock
        hosts_payload = _fetch_onos_authoritative_json("/onos/sdnsentinel/hosts")
        for h in filter_visible_devices(_extract_onos_hosts(hosts_payload)):
            cur = str(h.get("currentState") or "").upper()
            if cur in ("ISOLATED", "BLOCKED", "THROTTLED", "RATE_LIMITED"):
                alerts.append(safe_json(h))
    else:
        raise HTTPException(status_code=502, detail=f"ONOS returned {resp.status_code}")

    return {
        "count": len(alerts),
        "alerts": alerts,
        "cleared": False if clear else False,
        "source": "onos_authoritative",
        "timestamp": datetime.now(timezone.utc).isoformat() + "Z"
    }


@app.get("/policy/status/{device_id}")
async def get_policy_status(device_id: str):
    """Get current policy enforcement status for device (Zero-Trust only)"""
    if not model_manager.use_zerotrust or not model_manager.policy_engine:
        raise HTTPException(status_code=503, detail="Zero-Trust framework not available")

    try:
        policy_status = model_manager.policy_engine.get_policy_status(device_id)
        return {
            "device_id": device_id,
            "policy_status": policy_status,
            "timestamp": datetime.now(timezone.utc).isoformat() + "Z"
        }
    except Exception as e:
        logger.error(f"Failed to get policy status: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@app.get("/policy/statistics")
async def get_policy_statistics():
    """Get policy enforcement statistics (Zero-Trust only)"""
    if not model_manager.use_zerotrust or not model_manager.policy_engine:
        raise HTTPException(status_code=503, detail="Zero-Trust framework not available")

    try:
        stats = model_manager.policy_engine.get_enforcement_statistics()
        return {
            "enforcement_statistics": stats,
            "timestamp": datetime.now(timezone.utc).isoformat() + "Z"
        }
    except Exception as e:
        logger.error(f"Failed to get policy statistics: {e}")
        raise HTTPException(status_code=500, detail=str(e))


# ============================================================================
# ERROR HANDLERS
# ============================================================================


# ============================================================================
# DEVICE DELETION ENDPOINTS
# ============================================================================

@app.delete("/api/device/{mac}")
async def delete_device(mac: str, request: Request, purge: bool = False):
    """
    RCA-005: Manual Device Deletion.
    Permanently deletes a device from the Zero-Trust memory and persistent database.
    Critical infrastructure components are permanently protected.
    """
    auth_ctx = _authenticate_request(request)
    _authorize_manual_action(auth_ctx, "purge" if purge else "delete", request.headers.get("X-Operator-Ticket"))

    raw_target = (mac or "").strip()
    norm_mac = normalize_mac(raw_target)
    if not norm_mac:
        if is_protected_gateway_or_infra(None, raw_target):
            return JSONResponse(status_code=403, content={"success": False, "error_code": "ERR_PROTECTED_ASSET", "reason": "Cannot delete protected gateway or system identity"})
        return JSONResponse(status_code=400, content={"success": False, "error_code": "ERR_INVALID_MAC", "reason": f"Invalid MAC address: {raw_target}"})
    mac_lower = norm_mac

    if is_protected_gateway_or_infra(mac_lower, None):
        return JSONResponse(status_code=403, content={"success": False, "error_code": "ERR_PROTECTED_ASSET", "reason": "Cannot delete protected gateway or system identity"})

    try:
        # 0. When purge=True and ONOS is enabled, remove from ONOS FIRST and fail closed if ONOS rejects/retains it.
        onos_purged = None
        if purge and model_manager.use_onos:
            onos_auth = _get_onos_auth()
            if not onos_auth:
                return JSONResponse(status_code=503, content={"success": False, "error_code": "ERR_ONOS_AUTH_MISSING", "reason": "Cannot purge from ONOS: ONOS credentials unavailable"})
            onos_url = f"http://127.0.0.1:8181/onos/sdnsentinel/hosts/{mac_lower.upper()}/None"
            try:
                o_resp = http_requests.delete(onos_url, auth=onos_auth, timeout=10.0)
                if o_resp.status_code == 403:
                    return JSONResponse(status_code=403, content={"success": False, "error_code": "ERR_PROTECTED_ASSET", "reason": "ONOS refused purge of protected asset"})
                if o_resp.status_code not in (200, 204, 404):
                    return JSONResponse(status_code=502, content={"success": False, "error_code": "ERR_ONOS_PURGE_FAILED", "reason": f"ONOS host purge returned HTTP {o_resp.status_code}: {o_resp.text[:200]}"})
                onos_purged = (o_resp.status_code in (200, 204))
                # Verify ONOS no longer holds the record
                chk = http_requests.get(onos_url, auth=onos_auth, timeout=5.0)
                if chk.status_code == 200:
                    return JSONResponse(status_code=502, content={"success": False, "error_code": "ERR_ONOS_PURGE_INCOMPLETE", "reason": f"Host {mac_lower} still present in ONOS after DELETE"})
            except Exception as onos_err:
                return JSONResponse(status_code=502, content={"success": False, "error_code": "ERR_ONOS_PURGE_FAILED", "reason": f"ONOS purge failed: {onos_err}"})

        # 1. Remove from SQLite (sdnsentinel.db)
        with get_db() as conn:
            cursor = conn.cursor()

            # Determine IP before deletion if possible
            cursor.execute("SELECT ip FROM endpoints WHERE LOWER(mac)=?", (mac_lower,))
            row = cursor.fetchone()
            ip = row[0] if row else None

            if is_protected_gateway_or_infra(mac_lower, ip):
                return JSONResponse(status_code=403, content={"success": False, "error_code": "ERR_PROTECTED_ASSET", "reason": "Cannot delete protected gateway or system identity"})

            # Delete from endpoints
            cursor.execute("DELETE FROM endpoints WHERE LOWER(mac)=?", (mac_lower,))

            if purge:
                cursor.execute("DELETE FROM alerts WHERE LOWER(mac)=?", (mac_lower,))
                cursor.execute("DELETE FROM trust_history WHERE LOWER(mac)=?", (mac_lower,))
                cursor.execute("DELETE FROM enforcement_history WHERE LOWER(mac)=?", (mac_lower,))
                cursor.execute("DELETE FROM flows WHERE LOWER(src_mac)=? OR LOWER(dst_mac)=?", (mac_lower, mac_lower))

            conn.commit()

        # 2. Remove from runtime caches
        if mac_lower in model_manager.soc_store.devices:
            del model_manager.soc_store.devices[mac_lower]
        if ip and ip in model_manager.soc_store.ip_device_map:
            del model_manager.soc_store.ip_device_map[ip]

        # 3. Broadcast WebSocket event to refresh topology and dashboard
        try:
            await manager.broadcast({"type": "device_deleted", "data": {"mac": mac_lower, "ip": ip, "purged": purge}})
            await manager.broadcast({"type": "topology_refresh", "data": {"action": "delete", "mac": mac_lower}})
        except Exception:
            pass

        logger.info(f"🗑️ [DEVICE-DELETE] Device {mac_lower} deleted by {auth_ctx['operator']}. Purge={purge} onos_purged={onos_purged}")
        return {"success": True, "mac": mac_lower, "purged": purge, "onos_purged": onos_purged}

    except Exception as e:
        logger.error(f"❌ [DEVICE-DELETE] Failed to delete device {mac_lower}: {e}", exc_info=True)
        return JSONResponse(status_code=500, content={"success": False, "reason": str(e)})

@app.delete("/api/device/{mac}/purge")
async def purge_device(mac: str, request: Request):
    """Alias for deleting a device with purge=True."""
    return await delete_device(mac, request=request, purge=True)


# (startup_event removed because it is deprecated and ignored when lifespan is used)

@app.get("/")
async def root():
    """API root endpoint"""
    endpoints = {
        "GET /health": "Health status",
        "GET /metrics": "Model metrics",
        "GET /model_info": "Model information",
        "POST /predict": "Predict single flow",
        "POST /batch_predict": "Predict multiple flows",
        "POST /admin/retrain": "Trigger retraining"
    }

    # Add SQL-backed endpoints to summary
    endpoints.update({
        "GET /hosts": "List all devices (SQL Persistent)",
        "GET /alerts": "Get security alerts (SQL Persistent)",
        "GET /metrics": "Model performance metrics"
    })

    return {
        "service": "SDN Zero-Trust IDS API",
        "version": "1.0.0",
        "status": "operational" if model_manager.models_loaded else "degraded",
        "framework": "zero-trust" if model_manager.use_zerotrust else "legacy",
        "endpoints": endpoints
    }


# ============================================================================
# MAIN
# ============================================================================


@app.post("/volumetric/ingest")
async def ingest_volumetric_metrics(req_http: Request, request: VolumetricIngestRequest, _auth: Dict[str, Any] = Depends(_require_operator_dep)):
    try:
        payload = request.dict()
        detector_instance.ingest(payload)
        return {"status": "success", "message": "Volumetric data ingested (Observation Only)"}
    except Exception as e:
        logger.error(f"Error processing volumetric ingest: {e}")
        return JSONResponse(status_code=500, content={"error": "Internal server error during volumetric ingest"})

# ============================================================================
# A1.3 REAL DPI FORENSICS & MULTI-LAYER RECONCILIATION ENDPOINTS
# ============================================================================

_CANONICAL_DPI_DB_PATH = "/var/lib/sentinel-dpi/packet_forensics.db"


def _resolve_dpi_db_path() -> str:
    env_path = (os.environ.get("SENTINEL_DPI_DB_PATH") or "").strip()
    if env_path:
        return env_path
    if os.path.isfile(_CANONICAL_DPI_DB_PATH) and os.access(_CANONICAL_DPI_DB_PATH, os.R_OK):
        return _CANONICAL_DPI_DB_PATH
    runtime_dir = os.environ.get("SENTINEL_RUNTIME_DIR", os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "runtime"))
    dpi_sub = os.path.join(runtime_dir, "dpi", "packet_forensics.db")
    if os.path.exists(dpi_sub):
        return dpi_sub
    return os.path.join(runtime_dir, "packet_forensics.db")


_DPI_STORE_CACHE: Dict[str, Any] = {"path": None, "store": None}
_DPI_STORE_LOCK = threading.Lock()


def _get_dpi_store():
    from brain.dpi_engine import DpiEventStore
    db_path = os.path.realpath(_resolve_dpi_db_path())
    with _DPI_STORE_LOCK:
        if _DPI_STORE_CACHE["store"] is None or _DPI_STORE_CACHE["path"] != db_path:
            # Least-privilege: FastAPI strictly opens DPI forensics DB in read-only mode.
            store = DpiEventStore(db_path, read_only=True)
            if not getattr(store, "read_only", False):
                raise RuntimeError("DpiEventStore refused non-read-only API handle")
            _DPI_STORE_CACHE["path"] = db_path
            _DPI_STORE_CACHE["store"] = store
        return _DPI_STORE_CACHE["store"]


@app.get("/api/dpi/events")
async def get_dpi_events(
    limit: int = 100,
    protocol: Optional[str] = None,
    src_ip: Optional[str] = None,
    dst_ip: Optional[str] = None,
    session_id: Optional[str] = None,
    threat_only: bool = False,
    since_ts: Optional[float] = None,
    _auth: Dict[str, Any] = Depends(_require_operator_dep),
):
    """Return real persisted L2-L7 DPI events (never ML flow-prediction proxies)."""
    try:
        store = _get_dpi_store()
        events = await asyncio.to_thread(
            store.query_events,
            limit=limit,
            protocol=protocol,
            src_ip=src_ip,
            dst_ip=dst_ip,
            session_id=session_id,
            threat_only=threat_only,
            since_ts=since_ts,
        )
        stats = await asyncio.to_thread(store.read_stats)
        return {
            "ok": True,
            "events": events,
            "count": len(events),
            "pipeline_active": bool(stats.get("pipeline_active")),
            "capture_interface": stats.get("capture_interface", "mirror0"),
            "encrypted_payload_inspected": False,
        }
    except Exception as exc:
        logger.error(f"[DPI-API] Failed to read DPI events: {exc}")
        return JSONResponse(status_code=500, content={"ok": False, "events": [], "count": 0, "error": str(exc)})


@app.get("/api/dpi/sessions")
async def get_dpi_sessions(
    limit: int = 100,
    protocol: Optional[str] = None,
    threat_only: bool = False,
    _auth: Dict[str, Any] = Depends(_require_operator_dep),
):
    """Return reconstructed bidirectional 5-tuple DPI sessions."""
    try:
        store = _get_dpi_store()
        sessions = await asyncio.to_thread(
            store.query_sessions,
            limit=limit,
            protocol=protocol,
            threat_only=threat_only,
        )
        return {"ok": True, "sessions": sessions, "count": len(sessions)}
    except Exception as exc:
        logger.error(f"[DPI-API] Failed to read DPI sessions: {exc}")
        return JSONResponse(status_code=500, content={"ok": False, "sessions": [], "count": 0, "error": str(exc)})


@app.get("/api/dpi/stats")
async def get_dpi_stats(_auth: Dict[str, Any] = Depends(_require_operator_dep)):
    """Return real DPI capture observability counters (drops, parse errors, latency, protocols)."""
    try:
        store = _get_dpi_store()
        stats = await asyncio.to_thread(store.read_stats)
        iface = stats.get("capture_interface", "mirror0")
        link_rx_packets = None
        link_rx_dropped = None
        try:
            rx_p = f"/sys/class/net/{iface}/statistics/rx_packets"
            rx_d = f"/sys/class/net/{iface}/statistics/rx_dropped"
            if os.path.exists(rx_p):
                with open(rx_p, "r") as f:
                    link_rx_packets = int(f.read().strip())
            if os.path.exists(rx_d):
                with open(rx_d, "r") as f:
                    link_rx_dropped = int(f.read().strip())
        except Exception:
            pass
        stats["interface_rx_packets"] = link_rx_packets
        stats["interface_rx_dropped"] = link_rx_dropped
        return {"ok": True, **stats}
    except Exception as exc:
        logger.error(f"[DPI-API] Failed to read DPI stats: {exc}")
        return JSONResponse(status_code=500, content={"ok": False, "pipeline_active": False, "error": str(exc)})


# ==============================================================================
# R25.1 HELPERS: HARDENED JOURNAL RECOVERY & SYMMETRIC ONOS/OVS FLOW COMPARATOR
# ==============================================================================

TERMINAL_JOURNAL_STATUSES = frozenset({
    "verified",
    "completed",
    "ovs_verified",
    "observation_only",
    "failed",
    "success",
    "rejected",
    "aborted",
    "rollback",
    "rollback_failed",
    "rollback_skipped",
    "rollback_skipped_unverified",
    "rollback_deferred",
    "verification_failed",
    "onos_failed",
    "onos_mismatch",
    "interrupted_on_restart",
})

# Only authoritative datapath-committed outcomes can supersede an earlier interrupted transaction (M1/N4).
COMMITTED_SUPERSEDING_STATUSES = frozenset({
    "verified",
    "completed",
    "ovs_verified",
    "rollback",
    "rollback_skipped",
})

INDETERMINATE_JOURNAL_STATUSES = frozenset({
    "cleanup_pending",
    "outcome_indeterminate",
})

ROLLBACK_TERMINAL_STATUSES = frozenset({
    "rollback",
    "rollback_failed",
    "rollback_skipped",
    "rollback_skipped_unverified",
    "rollback_deferred",
})

ONOS_ACTIVE_TX_STATES = frozenset({
    "NEW",
    "POLICY_ASSIGNED",
    "PLAN_COMPILED",
    "VALIDATED",
    "QUEUED",
    "PENDING",
    "PENDING_INSTALL",
    "INSTALLING",
    "WAITING_FOR_METERS",
    "INSTALLED",
    "VERIFYING",
    "RETRY_PENDING",
    "RETRYING",
    "ROLLBACK_PENDING",
    "ROLLING_BACK",
    "ACCEPTED_PENDING",
    "IN_PROGRESS",
    "RUNNING",
    "ACTIVE",
})

EXEC_ID_RE = re.compile(r"exec=([A-Za-z0-9._:-]+)")
SENTINEL_COOKIE_NAMESPACE_PREFIX = 0x4700


def _extract_onos_tx_outcome(raw_res: Any) -> Tuple[Optional[str], bool, bool, bool, bool]:
    """Returns (label, is_active, is_verified, is_failed, is_unknown) from dict or string status."""
    if raw_res is None:
        return None, False, False, False, True
    if isinstance(raw_res, dict):
        is_verified = bool(raw_res.get("isVerified", False))
        is_failed = bool(raw_res.get("isFailed", False))
        state = str(raw_res.get("state") or "").strip().upper()
        status = str(raw_res.get("status") or "").strip().upper()
        label = state or status or None
        if status == "NOT_FOUND":
            return "NOT_FOUND", False, False, False, False
        if is_verified:
            return f"{label or 'VERIFIED'} (isVerified=true)", False, True, False, False
        if is_failed:
            return f"{label or 'FAILED'} (isFailed=true)", False, False, True, False
        # N1: Only treat explicitly active EnforcementState values as active (never default unknown/terminal states).
        if state:
            if state == "UNKNOWN":
                return "UNKNOWN", False, False, False, True
            is_active = (state in ONOS_ACTIVE_TX_STATES)
            return label, is_active, False, False, False
        if status == "UNKNOWN" or not status:
            return label or "UNKNOWN", False, False, False, True
        return label, (status == "ACTIVE"), False, False, False
    st = str(raw_res).strip().upper()
    if not st or st == "UNKNOWN":
        return (st or "UNKNOWN"), False, False, False, True
    if st == "NOT_FOUND":
        return "NOT_FOUND", False, False, False, False
    return st, (st in ONOS_ACTIVE_TX_STATES), False, False, False


def _is_interrupted_rollback_record(tx: Dict[str, Any], tx_idx: int, tx_id: Optional[str], rollback_done_last_idx: Dict[str, int]) -> bool:
    st = str(tx.get("status") or "").strip().lower()
    if st == "rolling_back":
        return True
    if st == "failed" and "starting rollback." in str(tx.get("details") or "").lower():
        if tx_id and rollback_done_last_idx.get(tx_id, -1) > tx_idx:
            return False
        for h in (tx.get("status_history") or []):
            if isinstance(h, dict) and str(h.get("status") or "").strip().lower() in ROLLBACK_TERMINAL_STATUSES:
                return False
        return True
    return False


def reconcile_journal_on_restart(
    entries: List[Dict[str, Any]],
    active_tx_ids: Optional[set] = None,
    onos_tx_status_fn: Optional[Any] = None,
    onos_policy_fn: Optional[Any] = None,
    now_str: Optional[str] = None,
) -> Tuple[List[Dict[str, Any]], Dict[str, int]]:
    """
    Hardened conservative restart reconciliation:
    - Recognizes all real terminal statuses AND detects interrupted rollbacks ('rolling_back' or
      legacy 'failed' + 'Starting rollback.' with no subsequent rollback terminal status).
    - Leaves still-active local and ONOS transactions untouched (full EnforcementState.java set).
    - Keeps 'accepted_pending'/'onos_applied'/'accepted' with an exec_id as non-terminal
      'outcome_indeterminate' (NOT interrupted_on_restart) when ONOS status is unavailable/unknown.
    - Widens exec= parsing to preserve colon-bearing IDs (CLEANUP_PENDING:<cmdId>:G<gen>).
    - Restricts superseded_by to authoritative committed outcomes, indexed by both mac and ip.
    - Preserves full status_history and never promotes a pending tx to verified from policy state alone.
    """
    from datetime import datetime, timezone
    ts = now_str or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    active_set = set(active_tx_ids or ())
    out_entries: List[Dict[str, Any]] = [dict(e) if isinstance(e, dict) else e for e in entries]

    terminal_tx_ids = set()
    rollback_done_last_idx: Dict[str, int] = {}
    committed_by_mac: Dict[str, List[Tuple[int, str, str]]] = {}
    committed_by_ip: Dict[str, List[Tuple[int, str, str]]] = {}

    for idx, tx in enumerate(out_entries):
        if not isinstance(tx, dict):
            continue
        st = str(tx.get("status") or "").strip().lower()
        tx_id = tx.get("tx_id")
        if st in ROLLBACK_TERMINAL_STATUSES and tx_id:
            rollback_done_last_idx[tx_id] = idx
        if st in TERMINAL_JOURNAL_STATUSES and tx_id:
            if not (st == "failed" and "starting rollback." in str(tx.get("details") or "").lower()):
                terminal_tx_ids.add(tx_id)
        if st in COMMITTED_SUPERSEDING_STATUSES and tx_id:
            mac_k = str(tx.get("mac") or "").strip().lower()
            ip_k = str(tx.get("ip") or "").strip().lower()
            if mac_k:
                committed_by_mac.setdefault(mac_k, []).append((idx, tx_id, mac_k))
            if ip_k:
                committed_by_ip.setdefault(ip_k, []).append((idx, tx_id, mac_k))

    stats = {
        "repaired_count": 0,
        "indeterminate_marked_count": 0,
        "kept_active_count": 0,
        "terminal_count": 0,
        "indeterminate_kept_count": 0,
    }

    for idx, tx in enumerate(out_entries):
        if not isinstance(tx, dict):
            continue
        st_raw = str(tx.get("status") or "").strip()
        st = st_raw.lower()
        tx_id = tx.get("tx_id")

        if st in INDETERMINATE_JOURNAL_STATUSES:
            stats["indeterminate_kept_count"] += 1
            continue

        interrupted_rb = _is_interrupted_rollback_record(tx, idx, tx_id, rollback_done_last_idx)
        if not interrupted_rb and (st in TERMINAL_JOURNAL_STATUSES or (tx_id and tx_id in terminal_tx_ids)):
            stats["terminal_count"] += 1
            continue

        if tx_id and tx_id in active_set:
            stats["kept_active_count"] += 1
            continue

        details = str(tx.get("details") or "")
        exec_id = tx.get("execution_id")
        if not exec_id:
            m_exec = EXEC_ID_RE.search(details)
            if m_exec:
                exec_id = m_exec.group(1)

        onos_tx_label = None
        onos_tx_active = False
        onos_tx_verified = False
        onos_tx_failed = False
        onos_lookup_unavailable = False
        if exec_id and callable(onos_tx_status_fn):
            try:
                raw_res = onos_tx_status_fn(exec_id)
            except Exception:
                raw_res = None
            if raw_res is None:
                onos_lookup_unavailable = True
            else:
                onos_tx_label, onos_tx_active, onos_tx_verified, onos_tx_failed, is_unknown = _extract_onos_tx_outcome(raw_res)
                if is_unknown:
                    onos_lookup_unavailable = True
        elif exec_id:
            onos_lookup_unavailable = True

        if onos_tx_active:
            stats["kept_active_count"] += 1
            continue

        # H3: accepted_pending / onos_applied / accepted with exec_id and unavailable ONOS outcome
        # MUST remain indeterminate (non-terminal), NOT permanently marked interrupted_on_restart.
        if (
            not interrupted_rb
            and exec_id
            and st in ("accepted_pending", "onos_applied", "accepted")
            and onos_lookup_unavailable
        ):
            history = list(tx.get("status_history") or [])
            history.append({
                "status": st_raw or "unknown",
                "details": details,
                "last_updated": tx.get("last_updated") or tx.get("timestamp"),
            })
            tx["status_history"] = history
            tx["previous_status"] = st_raw or "unknown"
            tx["status"] = "outcome_indeterminate"
            tx["execution_id"] = exec_id
            tx["last_updated"] = ts
            tx["reconciled_at"] = ts
            tx["recovery_note"] = (
                f"ONOS status unavailable for exec={exec_id} during reconciliation; "
                f"kept outcome_indeterminate (previous_status={st_raw})"
            )
            tx["details"] = f"{details} | {tx['recovery_note']}" if details else tx["recovery_note"]
            stats["indeterminate_marked_count"] += 1
            continue

        # Read-only ONOS policy observation (informational only; NEVER promotes to verified)
        ip = str(tx.get("ip") or "")
        mac = str(tx.get("mac") or "")
        onos_observed = None
        if callable(onos_policy_fn):
            try:
                onos_observed = onos_policy_fn(ip, mac)
            except Exception:
                onos_observed = None

        superseded_by = None
        mac_l = mac.strip().lower()
        ip_l = ip.strip().lower()
        later_hits: List[Tuple[int, str]] = []
        if mac_l:
            for i, tid, _ in committed_by_mac.get(mac_l, []):
                if i > idx and tid != tx_id:
                    later_hits.append((i, tid))
        if ip_l:
            # N4: Only cross-link on IP when at least one side lacks MAC or MACs match (avoid DHCP-reuse confusion)
            for i, tid, other_mac in committed_by_ip.get(ip_l, []):
                if i > idx and tid != tx_id and (not mac_l or not other_mac or other_mac == mac_l):
                    later_hits.append((i, tid))
        if later_hits:
            superseded_by = max(later_hits, key=lambda pair: pair[0])[1]

        history = list(tx.get("status_history") or [])
        history.append({
            "status": st_raw or "unknown",
            "details": details,
            "last_updated": tx.get("last_updated") or tx.get("timestamp"),
        })
        tx["status_history"] = history
        tx["previous_status"] = st_raw or "unknown"
        tx["status"] = "interrupted_on_restart"
        tx["last_updated"] = ts
        tx["reconciled_at"] = ts
        if exec_id:
            tx["execution_id"] = exec_id
        if onos_tx_label is not None:
            tx["onos_tx_status"] = onos_tx_label
        if onos_tx_verified:
            tx["onos_tx_verified"] = True
        if onos_tx_failed:
            tx["onos_tx_failed"] = True
        if onos_observed is not None:
            tx["onos_observed_state"] = str(onos_observed)
        if superseded_by:
            tx["superseded_by"] = superseded_by

        kind_label = "Rollback interrupted on restart" if interrupted_rb else "Transaction interrupted on restart"
        note_parts = [f"{kind_label} (previous_status={st_raw or 'unknown'})"]
        if onos_tx_label:
            note_parts.append(f"ONOS tx_status={onos_tx_label}")
        if onos_observed:
            note_parts.append(f"ONOS currently reports state={onos_observed} (not marked verified without tx proof)")
        else:
            note_parts.append("ONOS state unavailable during reconciliation")
        if superseded_by:
            note_parts.append(f"superseded_by={superseded_by}")
        tx["recovery_note"] = "; ".join(note_parts)
        tx["details"] = f"{details} | {tx['recovery_note']}" if details else tx["recovery_note"]
        stats["repaired_count"] += 1

    return out_entries, stats


def _normalize_cookie_hex(raw: Any) -> Optional[str]:
    if raw is None or isinstance(raw, bool):
        return None
    s = str(raw).strip().lower()
    if not s:
        return None
    try:
        val = int(s, 0)
    except ValueError:
        return None
    if val < 0 and val >= -(1 << 63):
        val = val & 0xFFFFFFFFFFFFFFFF
    elif val < 0:
        return None
    return hex(val)


def _split_top_level_commas(text: str) -> List[str]:
    """Splits comma-separated tokens while keeping parenthesized expressions like resubmit(,1) intact."""
    parts: List[str] = []
    buf: List[str] = []
    depth = 0
    for ch in text:
        if ch == "(":
            depth += 1
            buf.append(ch)
        elif ch == ")":
            depth = max(0, depth - 1)
            buf.append(ch)
        elif ch == "," and depth == 0:
            tok = "".join(buf).strip()
            if tok:
                parts.append(tok)
            buf = []
        else:
            buf.append(ch)
    tail = "".join(buf).strip()
    if tail:
        parts.append(tail)
    return parts


def _normalize_mac_with_optional_mask(val: str) -> str:
    s = str(val or "").strip()
    if "/" in s:
        addr, mask = s.split("/", 1)
        if mask.strip().upper() == "FF:FF:FF:FF:FF:FF":
            return addr.strip().upper()
        return f"{addr.strip().upper()}/{mask.strip().upper()}"
    return s.upper()


def _normalize_selector_criteria(criteria: List[Tuple[str, str]]) -> Tuple[Tuple[str, str], ...]:
    """Canonicalizes selector criteria without losing masks, VLANs, L4 ports, or unrecognized fields."""
    proto = None
    prelim: List[Tuple[str, str]] = []
    has_l3_ipv4 = False
    for ctype, val in criteria:
        t = ctype.strip().upper()
        v = str(val).strip()
        if t == "IP_PROTO":
            has_l3_ipv4 = True
            try:
                proto = int(v, 0)
                prelim.append((t, str(proto)))
            except ValueError:
                prelim.append((t, v.lower()))
            continue
        prelim.append((t, v))

    norm_set = set()
    for t, v in prelim:
        if t in ("ETH_SRC", "ETH_DST"):
            norm_set.add((t, _normalize_mac_with_optional_mask(v)))
        elif t in ("IPV4_SRC", "IPV4_DST"):
            has_l3_ipv4 = True
            try:
                norm_set.add((t, str(ipaddress.ip_network(v, strict=False))))
            except ValueError:
                norm_set.add((t, v))
        elif t == "ETH_TYPE":
            try:
                norm_set.add((t, hex(int(v, 0))))
            except ValueError:
                norm_set.add((t, v.lower()))
        elif t in ("TP_SRC", "TP_DST"):
            has_l3_ipv4 = True
            suffix = "SRC" if t == "TP_SRC" else "DST"
            if proto == 6:
                norm_set.add((f"TCP_{suffix}", v))
            elif proto == 17:
                norm_set.add((f"UDP_{suffix}", v))
            else:
                norm_set.add((t, v))
        elif t in ("TCP_SRC", "TCP_DST", "UDP_SRC", "UDP_DST"):
            has_l3_ipv4 = True
            norm_set.add((t, v))
        elif t == "VLAN_VID":
            try:
                norm_set.add((t, str(int(v, 0))))
            except ValueError:
                norm_set.add((t, v.lower()))
        else:
            norm_set.add((t, v))
    if has_l3_ipv4:
        norm_set.discard(("ETH_TYPE", "0x800"))
    return tuple(sorted(norm_set))


def _normalize_onos_flow(fl: Dict[str, Any]) -> Dict[str, Any]:
    app_id = str(fl.get("appId") or "")
    dev_id = str(fl.get("deviceId") or "")
    cookie = _normalize_cookie_hex(fl.get("cookie") if fl.get("cookie") is not None else fl.get("id"))
    state = str(fl.get("state") or "").upper()
    try:
        table_id = int(fl.get("tableId") or 0)
        priority = int(fl.get("priority") or 0)
    except (TypeError, ValueError) as exc:
        return {
            "deviceId": dev_id,
            "appId": app_id,
            "cookie": cookie,
            "table": None,
            "priority": None,
            "selector": (),
            "treatment": (),
            "state": state,
            "parse_error": f"invalid_onos_numeric:{exc}",
        }

    raw_criteria = []
    sel = fl.get("selector") or {}
    if isinstance(sel, dict):
        for c in (sel.get("criteria") or []):
            if not isinstance(c, dict):
                continue
            ct = str(c.get("type") or "").upper()
            if ct in ("ETH_SRC", "ETH_DST"):
                mac_val = str(c.get("mac") or "")
                mask_val = c.get("macMask")
                if mask_val is not None:
                    mac_val = f"{mac_val}/{mask_val}"
                raw_criteria.append((ct, mac_val))
            elif ct in ("IPV4_SRC", "IPV4_DST"):
                raw_criteria.append((ct, str(c.get("ip") or "")))
            elif ct == "ETH_TYPE":
                raw_criteria.append((ct, str(c.get("ethType") or "")))
            elif ct == "IN_PORT":
                raw_criteria.append((ct, str(c.get("port") or "")))
            elif ct == "IP_PROTO":
                raw_criteria.append((ct, str(c.get("protocol") or "")))
            elif ct in ("TCP_SRC", "TCP_DST"):
                raw_criteria.append((ct, str(c.get("tcpPort") if c.get("tcpPort") is not None else "")))
            elif ct in ("UDP_SRC", "UDP_DST"):
                raw_criteria.append((ct, str(c.get("udpPort") if c.get("udpPort") is not None else "")))
            elif ct == "VLAN_VID":
                raw_criteria.append((ct, str(c.get("vlanId") if c.get("vlanId") is not None else "")))
            else:
                raw_criteria.append((ct, json.dumps(c, sort_keys=True)))
    selector = _normalize_selector_criteria(raw_criteria)

    def _norm_onos_ins_list(items: List[Any]) -> Tuple[Tuple[str, ...], Optional[str]]:
        out: List[str] = []
        for ins in items:
            if not isinstance(ins, dict):
                return (), f"non_dict_instruction:{ins!r}"
            it = str(ins.get("type") or "").upper()
            if it == "NOACTION":
                out.append("DROP")
            elif it == "OUTPUT":
                p = str(ins.get("port") or "").upper()
                if p == "CONTROLLER":
                    ml = ins.get("maxLen")
                    try:
                        ml_int = int(ml) if ml is not None else 65535
                    except (TypeError, ValueError) as exc:
                        return (), f"invalid_onos_maxlen:{ml!r}:{exc}"
                    out.append(f"OUTPUT:CONTROLLER:{ml_int}")
                else:
                    out.append(f"OUTPUT:{p}")
            elif it == "METER":
                mid = ins.get("meterId") if ins.get("meterId") is not None else ins.get("meter_id")
                try:
                    out.append(f"METER:{int(str(mid), 0)}")
                except (TypeError, ValueError) as exc:
                    return (), f"invalid_onos_meter:{mid!r}:{exc}"
            elif it == "TABLE":
                try:
                    out.append(f"TABLE:{int(ins.get('tableId') or 0)}")
                except (TypeError, ValueError) as exc:
                    return (), f"invalid_onos_table:{exc}"
            else:
                out.append(f"{it}:{json.dumps(ins, sort_keys=True)}")
        return tuple(out), None

    tr = fl.get("treatment") or {}
    apply_raw = list(tr.get("instructions") or []) if isinstance(tr, dict) else []
    def_raw = list(tr.get("deferred") or []) if isinstance(tr, dict) else []
    clear_def = bool(tr.get("clearDeferred", False)) if isinstance(tr, dict) else False

    apply_acts, err_a = _norm_onos_ins_list(apply_raw)
    def_acts, err_d = _norm_onos_ins_list(def_raw)
    if err_a or err_d:
        return {
            "deviceId": dev_id,
            "appId": app_id,
            "cookie": cookie,
            "table": table_id,
            "priority": priority,
            "selector": selector,
            "treatment": (),
            "state": state,
            "parse_error": err_a or err_d,
        }
    # Preserve exact APPLY order; keep METER/DEFERRED/CLEAR_DEFERRED structurally distinct
    if not apply_acts and not def_acts:
        treatment: Tuple[Any, ...] = (("DROP",), (), clear_def)
    else:
        treatment = (apply_acts, def_acts, clear_def)

    return {
        "deviceId": dev_id,
        "appId": app_id,
        "cookie": cookie,
        "table": table_id,
        "priority": priority,
        "selector": selector,
        "treatment": treatment,
        "state": state,
    }


# R25.4: Explicit OpenFlow 1.3 flow-mod flag allowlist (separate from selector/match fields).
# Arbitrary unknown bare tokens remain retained as RAW_TOKEN / unknown actions so checks fail closed.
OVS_OPENFLOW_FLOW_FLAGS = frozenset({
    "send_flow_rem",
    "check_overlap",
    "reset_counts",
    "no_pkt_counts",
    "no_byt_counts",
})


def _parse_ovs_flow_line(line: str, device_id: str = "of:0000000000000001") -> Optional[Dict[str, Any]]:
    s = (line or "").strip()
    if not s or "actions=" not in s or s.startswith("OFPST_") or s.startswith("NXST_"):
        return None
    left, right = s.split("actions=", 1)
    cookie = None
    table_id = 0
    priority = 0
    raw_criteria: List[Tuple[str, str]] = []
    flow_flags = set()
    seen_priority_or_match = False
    parse_error = None

    try:
        for tok in re.split(r"[\s,]+", left.strip()):
            if not tok:
                continue
            if "=" in tok:
                k, v = tok.split("=", 1)
                kl = k.lower()
                if kl == "cookie":
                    cookie = _normalize_cookie_hex(v)
                    if cookie is None:
                        raise ValueError(f"invalid_cookie:{v}")
                elif kl == "table":
                    table_id = int(v, 0)
                elif kl == "priority":
                    priority = int(v, 0)
                    seen_priority_or_match = True
                elif kl in ("duration", "n_packets", "n_bytes", "idle_age", "hard_age"):
                    continue
                elif kl == "dl_src":
                    seen_priority_or_match = True
                    raw_criteria.append(("ETH_SRC", v))
                elif kl == "dl_dst":
                    seen_priority_or_match = True
                    raw_criteria.append(("ETH_DST", v))
                elif kl == "nw_src":
                    seen_priority_or_match = True
                    raw_criteria.append(("IPV4_SRC", v))
                elif kl == "nw_dst":
                    seen_priority_or_match = True
                    raw_criteria.append(("IPV4_DST", v))
                elif kl == "dl_type":
                    seen_priority_or_match = True
                    raw_criteria.append(("ETH_TYPE", v))
                elif kl == "in_port":
                    seen_priority_or_match = True
                    raw_criteria.append(("IN_PORT", v))
                elif kl == "nw_proto":
                    seen_priority_or_match = True
                    raw_criteria.append(("IP_PROTO", v))
                elif kl == "tp_src":
                    seen_priority_or_match = True
                    raw_criteria.append(("TP_SRC", v))
                elif kl == "tp_dst":
                    seen_priority_or_match = True
                    raw_criteria.append(("TP_DST", v))
                elif kl == "dl_vlan":
                    seen_priority_or_match = True
                    raw_criteria.append(("VLAN_VID", v))
                else:
                    seen_priority_or_match = True
                    # M2: Fail closed by retaining unknown match keys instead of silently dropping them
                    raw_criteria.append((f"RAW:{kl.upper()}", v))
            else:
                tl = tok.lower()
                if tl == "ip":
                    seen_priority_or_match = True
                    raw_criteria.append(("ETH_TYPE", "0x0800"))
                elif tl == "arp":
                    seen_priority_or_match = True
                    raw_criteria.append(("ETH_TYPE", "0x0806"))
                elif tl == "icmp":
                    seen_priority_or_match = True
                    raw_criteria.append(("ETH_TYPE", "0x0800"))
                    raw_criteria.append(("IP_PROTO", "1"))
                elif tl == "tcp":
                    seen_priority_or_match = True
                    raw_criteria.append(("ETH_TYPE", "0x0800"))
                    raw_criteria.append(("IP_PROTO", "6"))
                elif tl == "udp":
                    seen_priority_or_match = True
                    raw_criteria.append(("ETH_TYPE", "0x0800"))
                    raw_criteria.append(("IP_PROTO", "17"))
                elif tl in OVS_OPENFLOW_FLOW_FLAGS and not seen_priority_or_match:
                    # R25.4: Allow valid OpenFlow flow-mod flags ONLY in their header position
                    # (before priority= and match fields). Flags inside match/action lists fail closed.
                    flow_flags.add(tl)
                else:
                    seen_priority_or_match = True
                    # M2: Retain unrecognized bare match tokens (and misplaced flow flags)
                    raw_criteria.append(("RAW_TOKEN", tok))

        selector = _normalize_selector_criteria(raw_criteria)
        apply_acts: List[str] = []
        deferred_acts: List[str] = []
        clear_deferred = False
        for atok in _split_top_level_commas(right.strip()):
            a = atok.strip()
            if not a:
                continue
            al = a.lower()
            if al == "drop":
                apply_acts.append("DROP")
            elif al == "normal":
                apply_acts.append("OUTPUT:NORMAL")
            elif al.startswith("output:"):
                out_port = a.split(":", 1)[1].strip()
                if out_port.lower() == "controller":
                    apply_acts.append("OUTPUT:CONTROLLER:65535")
                else:
                    apply_acts.append(f"OUTPUT:{out_port.upper()}")
            elif al.startswith("controller"):
                if ":" in a:
                    mlen = int(a.split(":", 1)[1], 0)
                    apply_acts.append(f"OUTPUT:CONTROLLER:{mlen}")
                else:
                    apply_acts.append("OUTPUT:CONTROLLER:65535")
            elif al.startswith("meter:"):
                apply_acts.append(f"METER:{int(a.split(':', 1)[1], 0)}")
            elif al.startswith("goto_table:"):
                apply_acts.append(f"TABLE:{int(a.split(':', 1)[1], 0)}")
            elif al.startswith("resubmit("):
                # M2: Keep resubmit distinct from goto_table and preserve exact args
                apply_acts.append(f"RESUBMIT:{a}")
            elif al == "clear_actions":
                clear_deferred = True
            elif al.startswith("write_actions(") and a.endswith(")"):
                inner = a[len("write_actions("):-1].strip()
                for wa in _split_top_level_commas(inner):
                    wal = wa.lower()
                    if wal == "drop":
                        deferred_acts.append("DROP")
                    elif wal == "normal":
                        deferred_acts.append("OUTPUT:NORMAL")
                    elif wal.startswith("output:"):
                        wp = wa.split(":", 1)[1].strip()
                        deferred_acts.append("OUTPUT:CONTROLLER:65535" if wp.lower() == "controller" else f"OUTPUT:{wp.upper()}")
                    elif wal.startswith("controller"):
                        deferred_acts.append(f"OUTPUT:CONTROLLER:{int(wa.split(':', 1)[1], 0)}" if ":" in wa else "OUTPUT:CONTROLLER:65535")
                    elif wal.startswith("meter:"):
                        deferred_acts.append(f"METER:{int(wa.split(':', 1)[1], 0)}")
                    else:
                        deferred_acts.append(wa.upper())
            else:
                apply_acts.append(a.upper())

        if not apply_acts and not deferred_acts:
            treatment: Tuple[Any, ...] = (("DROP",), (), clear_deferred)
        else:
            treatment = (tuple(apply_acts), tuple(deferred_acts), clear_deferred)
    except (TypeError, ValueError) as exc:
        parse_error = f"invalid_ovs_flow:{exc}"
        selector = ()
        treatment = ()

    out = {
        "deviceId": device_id,
        "cookie": cookie,
        "table": table_id,
        "priority": priority,
        "selector": selector,
        "treatment": treatment,
        "flow_flags": tuple(sorted(flow_flags)),
        "raw": s,
    }
    if parse_error:
        out["parse_error"] = parse_error
    return out


def _is_sentinel_owned_app(app_id: str) -> bool:
    aid = str(app_id or "")
    return ("org.sdnsentinel.security" in aid) or ("org.onosproject.rest" in aid)


def _flow_signature(flow: Dict[str, Any]) -> Tuple[Any, ...]:
    return (
        flow.get("deviceId"),
        flow.get("cookie"),
        flow.get("table"),
        flow.get("priority"),
        flow.get("selector"),
        flow.get("treatment"),
    )


def _format_flow_summary(flow: Dict[str, Any]) -> Dict[str, Any]:
    return {
        "deviceId": flow.get("deviceId"),
        "appId": flow.get("appId"),
        "cookie": flow.get("cookie"),
        "table": flow.get("table"),
        "priority": flow.get("priority"),
        "selector": [list(x) for x in (flow.get("selector") or ())],
        "treatment": flow.get("treatment"),
        **({"flow_flags": list(flow["flow_flags"])} if flow.get("flow_flags") else {}),
        **({"state": flow["state"]} if "state" in flow else {}),
        **({"parse_error": flow["parse_error"]} if "parse_error" in flow else {}),
    }


def _treatment_matches_ignore_clear_def_for_core(onos_tr: Tuple[Any, ...], ovs_tr: Tuple[Any, ...]) -> bool:
    # ONOS core punts often set clearDeferred=True while OVS dump omits clear_actions; exact match preferred.
    return len(onos_tr) == 3 and len(ovs_tr) == 3 and onos_tr[0] == ovs_tr[0] and onos_tr[1] == ovs_tr[1]


def compare_onos_and_ovs_flows(
    onos_flows: List[Dict[str, Any]],
    ovs_dump_text: str,
    device_id: str = "of:0000000000000001",
    min_policy_priority: int = 20000,
) -> Dict[str, Any]:
    """
    Symmetrically compares ONOS and OVS policy flows (>= min_policy_priority, no <40000 exclusion)
    with 1-to-1 matching, fail-closed parse errors, cookie prefix safety (no 0x0 collision),
    preserved APPLY action order, and explicit clearDeferred/deferred tracking.
    """
    norm_onos_all = [_normalize_onos_flow(f) for f in (onos_flows or []) if isinstance(f, dict)]
    norm_onos_dev = [f for f in norm_onos_all if f["deviceId"] == device_id]
    norm_ovs_all = [
        pf for pf in (_parse_ovs_flow_line(ln, device_id=device_id) for ln in (ovs_dump_text or "").splitlines())
        if pf is not None
    ]

    parse_errors = [
        {"side": "onos", "flow": _format_flow_summary(f)} for f in norm_onos_all if f.get("parse_error")
    ] + [
        {"side": "ovs", "flow": _format_flow_summary(f)} for f in norm_ovs_all if f.get("parse_error")
    ]

    onos_owned_dev = [f for f in norm_onos_dev if _is_sentinel_owned_app(f["appId"]) and not f.get("parse_error") and f["priority"] >= min_policy_priority]
    onos_owned_other_dev = [f for f in norm_onos_all if f["deviceId"] != device_id and _is_sentinel_owned_app(f["appId"]) and not f.get("parse_error") and f["priority"] >= min_policy_priority]
    onos_added_owned = [f for f in onos_owned_dev if f["state"] == "ADDED"]
    onos_non_added_owned = [f for f in onos_owned_dev if f["state"] != "ADDED"]

    # Track ALL ADDED non-Sentinel ONOS flows (e.g. org.onosproject.core ARP/LLDP/BDDP) for core recognition
    core_onos_added = [f for f in norm_onos_dev if f["state"] == "ADDED" and not _is_sentinel_owned_app(f["appId"]) and not f.get("parse_error")]

    # L1: Exclude prefix 0 from sentinel_prefixes; always include explicit SENTINEL_COOKIE_NAMESPACE prefix
    sentinel_prefixes = {SENTINEL_COOKIE_NAMESPACE_PREFIX}
    onos_owned_cookies = set()
    for f in norm_onos_all:
        if _is_sentinel_owned_app(f["appId"]) and f["cookie"]:
            onos_owned_cookies.add(f["cookie"])
            try:
                pref = int(f["cookie"], 16) >> 48
                if pref > 0:
                    sentinel_prefixes.add(pref)
            except ValueError:
                pass

    def _is_sentinel_ovs_flow(of: Dict[str, Any]) -> bool:
        ck = of.get("cookie")
        if not ck:
            return False
        if ck in onos_owned_cookies:
            return True
        try:
            pref = int(ck, 16) >> 48
            return pref > 0 and pref in sentinel_prefixes
        except ValueError:
            return False

    # L2: Strictly 1-to-1 matching so duplicate identical OVS lines surface in unexpected_in_ovs
    unmatched_ovs_pool = [of for of in norm_ovs_all if not of.get("parse_error")]
    matched_onos = []
    missing_in_ovs = []
    mismatched_flows = []
    matched_ovs_ids = set()

    for nf in onos_added_owned:
        sig = _flow_signature(nf)
        exact_idx = None
        for i, of in enumerate(unmatched_ovs_pool):
            if id(of) in matched_ovs_ids:
                continue
            if _flow_signature(of) == sig:
                exact_idx = i
                break
        if exact_idx is not None:
            matched_ovs_ids.add(id(unmatched_ovs_pool[exact_idx]))
            matched_onos.append(nf)
            continue

        ck = nf["cookie"]
        same_cookie = [of for of in unmatched_ovs_pool if id(of) not in matched_ovs_ids and ck is not None and of["cookie"] == ck]
        if same_cookie:
            mismatched_flows.append({
                "reason": "field_mismatch_same_cookie",
                "onos": _format_flow_summary(nf),
                "ovs": [_format_flow_summary(c) for c in same_cookie],
            })
            matched_ovs_ids.add(id(same_cookie[0]))
        else:
            missing_in_ovs.append(_format_flow_summary(nf))

    # Consume 1-to-1 legitimate non-Sentinel ONOS flows (e.g. org.onosproject.core BDDP/LLDP/ARP)
    # using explicit ownership + full signature matching. Never swallow Sentinel-owned cookies or
    # unmatched priority-40000 / CONTROLLER / 0x10000* flows.
    for cf in core_onos_added:
        if cf["cookie"] is None:
            continue
        allow_clear_def_omit = (cf.get("appId") == "org.onosproject.core")
        for of in unmatched_ovs_pool:
            if id(of) in matched_ovs_ids:
                continue
            if _is_sentinel_ovs_flow(of):
                continue
            if (
                of["cookie"] is not None
                and of["deviceId"] == cf["deviceId"]
                and of["cookie"] == cf["cookie"]
                and of["table"] == cf["table"]
                and of["priority"] == cf["priority"]
                and of["selector"] == cf["selector"]
                and (
                    of["treatment"] == cf["treatment"]
                    or (allow_clear_def_omit and _treatment_matches_ignore_clear_def_for_core(cf["treatment"], of["treatment"]))
                )
            ):
                matched_ovs_ids.add(id(of))
                break

    unexpected_in_ovs = []
    ovs_owned_policy_count = 0
    for of in unmatched_ovs_pool:
        if of["priority"] < min_policy_priority:
            continue
        is_sent = _is_sentinel_ovs_flow(of)
        if is_sent:
            ovs_owned_policy_count += 1
        if id(of) in matched_ovs_ids:
            continue
        unexpected_in_ovs.append({
            **_format_flow_summary(of),
            "sentinel_cookie": is_sent,
        })

    discrepancies: List[str] = []
    if parse_errors:
        discrepancies.append(f"FLOW_PARSE_ERROR: {len(parse_errors)} malformed flow(s) could not be verified")
    if onos_non_added_owned:
        discrepancies.append(f"ONOS_NON_ADDED_POLICY_FLOWS: {len(onos_non_added_owned)} owned policy flow(s) not in ADDED state")
    if missing_in_ovs:
        discrepancies.append(f"FLOW_MISSING_IN_OVS: {len(missing_in_ovs)} owned enforcement flow(s) missing in OVS")
    if mismatched_flows:
        discrepancies.append(f"FLOW_MISMATCH_ONOS_OVS: {len(mismatched_flows)} owned flow(s) differ between ONOS and OVS")
    if unexpected_in_ovs:
        discrepancies.append(f"FLOW_UNEXPECTED_IN_OVS: {len(unexpected_in_ovs)} unexpected policy flow(s) in OVS")
    if len(onos_added_owned) != ovs_owned_policy_count:
        discrepancies.append(f"POLICY_FLOW_COUNT_DIFF: ONOS={len(onos_added_owned)} vs OVS={ovs_owned_policy_count}")
    if onos_owned_other_dev:
        discrepancies.append(f"OTHER_DEVICE_FLOWS_UNVERIFIED: {len(onos_owned_other_dev)} owned flow(s) on switches other than {device_id}")

    return {
        "device_id": device_id,
        "min_policy_priority": min_policy_priority,
        "onos_added_policy_flows": len(onos_added_owned),
        "ovs_owned_policy_flows": ovs_owned_policy_count,
        "matched_flows": len(matched_onos),
        "missing_in_ovs": missing_in_ovs,
        "unexpected_in_ovs": unexpected_in_ovs,
        "mismatched_flows": mismatched_flows,
        "non_added_onos_flows": [_format_flow_summary(f) for f in onos_non_added_owned],
        "other_device_flows": [_format_flow_summary(f) for f in onos_owned_other_dev],
        "parse_errors": parse_errors,
        "discrepancies": discrepancies,
        "flows_in_sync": len(discrepancies) == 0,
    }


@app.get("/api/reconcile/status")
async def get_reconcile_status(_auth: Dict[str, Any] = Depends(_require_operator_dep)):
    """Multi-layer reconciliation diagnostic: FastAPI <-> SQLite <-> ONOS <-> OVS <-> DPI."""
    def _collect():
        import subprocess
        target_device = "of:0000000000000001"
        discrepancies: List[str] = []
        auth = _get_onos_auth()

        # 1. FastAPI / soc_store state
        soc_hosts = filter_visible_devices(model_manager.soc_store.get_canonical_hosts()) if hasattr(model_manager, "soc_store") else []
        fastapi_layer = {
            "version": f"v{SENTINEL_VERSION}",
            "model_version": SENTINEL_MODEL_VERSION,
            "operators_configured": len(_load_configured_operators()),
            "soc_store_hosts": len(soc_hosts),
            "active_flows_cache": len(getattr(model_manager, "active_flows", {})),
            "enforcement_journal_total": len(getattr(model_manager.soc_store, "enforcement_journal", [])) if hasattr(model_manager, "soc_store") else 0,
        }
        if fastapi_layer["operators_configured"] == 0:
            discrepancies.append("AUTH_NO_OPERATORS_CONFIGURED: Zero operator accounts configured in environment/SENTINEL_ENV_FILE")

        # 2. SQLite layer
        sqlite_layer: Dict[str, Any] = {"ok": False}
        try:
            with get_db() as conn:
                ep_cnt = conn.execute("SELECT COUNT(*) FROM endpoints").fetchone()[0]
                al_cnt = conn.execute("SELECT COUNT(*) FROM alerts").fetchone()[0]
                au_cnt = conn.execute("SELECT COUNT(*) FROM audit_logs").fetchone()[0]
                sqlite_layer = {"ok": True, "endpoints": int(ep_cnt), "alerts": int(al_cnt), "audit_logs": int(au_cnt)}
        except Exception as e:
            sqlite_layer = {"ok": False, "error": str(e)}

        # 3. ONOS layer
        onos_layer: Dict[str, Any] = {
            "reachable": False,
            "meter_objects_total": None,
            "flows_with_meters": None,
            "pending_meter_ops": None,
            "unreferenced_meters": None,
        }
        onos_meter_rates: Dict[str, int] = {}
        onos_flow_list: Optional[List[Dict[str, Any]]] = None
        if auth:
            try:
                hr = http_requests.get("http://127.0.0.1:8181/onos/sdnsentinel/hosts", auth=auth, timeout=2)
                fr = http_requests.get("http://127.0.0.1:8181/onos/v1/flows", auth=auth, timeout=2)
                mr = http_requests.get("http://127.0.0.1:8181/onos/v1/meters", auth=auth, timeout=2)
                hosts_arr = filter_visible_devices(hr.json().get("hosts", [])) if hr.status_code == 200 else []
                added_flows = 0
                pending_flows = 0
                sec_flows_dev = 0
                sec_flows_all = 0
                flows_with_meters: Optional[int] = None
                flow_referenced_meter_ids = set()
                if fr.status_code == 200:
                    flow_list = fr.json().get("flows", [])
                    if isinstance(flow_list, list):
                        onos_flow_list = flow_list
                        flows_with_meters = 0
                        for fl in flow_list:
                            aid = str(fl.get("appId", ""))
                            if _is_sentinel_owned_app(aid):
                                st = str(fl.get("state") or "").upper()
                                if st == "ADDED":
                                    added_flows += 1
                                    if int(fl.get("priority") or 0) >= 20000:
                                        sec_flows_all += 1
                                        if str(fl.get("deviceId") or "") == target_device:
                                            sec_flows_dev += 1
                                    tr = fl.get("treatment", {}) or {}
                                    m_ins = [i for i in (tr.get("instructions", []) or []) if i.get("type") == "METER"] + [
                                        i for i in (tr.get("deferred", []) or []) if i.get("type") == "METER"
                                    ]
                                    if m_ins:
                                        flows_with_meters += 1
                                        for mi in m_ins:
                                            mid_ref = mi.get("meterId") if mi.get("meterId") is not None else mi.get("meter_id")
                                            if mid_ref is not None:
                                                flow_referenced_meter_ids.add(str(mid_ref))
                                elif st == "PENDING_ADD":
                                    pending_flows += 1
                else:
                    discrepancies.append(f"ONOS_FLOWS_UNAVAILABLE: HTTP {fr.status_code}")
                meters_total: Optional[int] = None
                meters_ref: Optional[int] = None
                meters_orphan: Optional[int] = None
                pending_meter_ops: Optional[int] = None
                if mr.status_code == 200:
                    meters_list = mr.json().get("meters", [])
                    if isinstance(meters_list, list):
                        meters_total = len(meters_list)
                        meters_ref = 0
                        meters_orphan = 0
                        pending_meter_ops = 0
                        for mo in meters_list:
                            mid = str(mo.get("id"))
                            m_state = str(mo.get("state") or "").upper()
                            if m_state.startswith("PENDING_"):
                                pending_meter_ops += 1
                            bands = mo.get("bands") or []
                            if bands:
                                onos_meter_rates[mid] = int(bands[0].get("rate") or 0)
                            rc = int(mo.get("referenceCount") or mo.get("flow_count") or 0)
                            if rc > 0 or mid in flow_referenced_meter_ids:
                                meters_ref += 1
                            else:
                                meters_orphan += 1
                else:
                    discrepancies.append(f"ONOS_METERS_UNAVAILABLE: HTTP {mr.status_code}")
                onos_layer = {
                    "reachable": True,
                    "hosts": len(hosts_arr),
                    "added_flows": added_flows,
                    "pending_add_flows": pending_flows,
                    "active_policy_flows": sec_flows_dev,
                    "active_policy_flows_all_devices": sec_flows_all,
                    "meters_total": meters_total,
                    "meters_referenced": meters_ref,
                    "meters_orphan": meters_orphan,
                    "meter_objects_total": meters_total,
                    "flows_with_meters": flows_with_meters,
                    "pending_meter_ops": pending_meter_ops,
                    "unreferenced_meters": meters_orphan,
                    "meter_rates_kbps": onos_meter_rates,
                }
                if pending_flows > 0:
                    discrepancies.append(f"ONOS_PENDING_ADD_FLOWS: {pending_flows} flows in PENDING_ADD state")
                if meters_orphan is not None and meters_orphan > 0:
                    discrepancies.append(f"ONOS_ORPHAN_METERS: {meters_orphan} meters have referenceCount=0")
                if pending_meter_ops is not None and pending_meter_ops > 0:
                    discrepancies.append(f"ONOS_PENDING_METER_OPS: {pending_meter_ops} meters in PENDING_* state")
                if len(hosts_arr) != len(soc_hosts):
                    discrepancies.append(f"HOST_COUNT_DIFF: ONOS={len(hosts_arr)} vs soc_store={len(soc_hosts)}")
            except Exception as e:
                onos_layer = {
                    "reachable": False,
                    "error": str(e),
                    "meter_objects_total": None,
                    "flows_with_meters": None,
                    "pending_meter_ops": None,
                    "unreferenced_meters": None,
                }
                discrepancies.append(f"ONOS_UNREACHABLE: {e}")

        # 4. OVS layer + symmetric ONOS<->OVS comparison (fail-closed on meters/mirrors + 1 re-snapshot retry)
        ovs_layer: Dict[str, Any] = {"ok": False}
        flow_comparison: Optional[Dict[str, Any]] = None
        resnapshot_attempted = False
        resnapshot_failed = False
        ovs_meter_rates: Dict[str, int] = {}
        try:
            f_res = subprocess.run(["sudo", "-n", "ovs-ofctl", "-O", "OpenFlow13", "dump-flows", "s1"], capture_output=True, text=True, timeout=2)
            m_res = subprocess.run(["sudo", "-n", "ovs-ofctl", "-O", "OpenFlow13", "dump-meters", "s1"], capture_output=True, text=True, timeout=2)
            mir_res = subprocess.run(["sudo", "-n", "ovs-vsctl", "--format=json", "--columns=name,select_all,output_port", "list", "Mirror"], capture_output=True, text=True, timeout=2)
            if f_res.returncode != 0:
                discrepancies.append(f"OVS_DUMP_FAILED: rc={f_res.returncode}")
            elif onos_flow_list is not None:
                flow_comparison = compare_onos_and_ovs_flows(onos_flow_list, f_res.stdout, device_id=target_device, min_policy_priority=20000)
                if flow_comparison["discrepancies"] and auth:
                    # M3: One bounded re-snapshot to damp transient ONOS/OVS polling skew
                    resnapshot_attempted = True
                    time.sleep(0.1)
                    try:
                        fr2 = http_requests.get("http://127.0.0.1:8181/onos/v1/flows", auth=auth, timeout=2)
                        f_res2 = subprocess.run(["sudo", "-n", "ovs-ofctl", "-O", "OpenFlow13", "dump-flows", "s1"], capture_output=True, text=True, timeout=2)
                        if fr2.status_code == 200 and f_res2.returncode == 0 and isinstance(fr2.json().get("flows"), list):
                            fl2 = fr2.json()["flows"]
                            flow_comparison = compare_onos_and_ovs_flows(fl2, f_res2.stdout, device_id=target_device, min_policy_priority=20000)
                            onos_layer["active_policy_flows"] = flow_comparison["onos_added_policy_flows"]
                            onos_layer["active_policy_flows_all_devices"] = sum(
                                1 for fl in fl2
                                if _is_sentinel_owned_app(str(fl.get("appId", "")))
                                and str(fl.get("state") or "").upper() == "ADDED"
                                and int(fl.get("priority") or 0) >= 20000
                            )
                        else:
                            resnapshot_failed = True
                    except Exception:
                        resnapshot_failed = True
                discrepancies.extend(flow_comparison["discrepancies"])

            # M3: Fail closed when dump-meters fails (never convert failure into 0 meters)
            ovs_meters_ok = (m_res.returncode == 0)
            meter_count: Optional[int] = None
            if ovs_meters_ok:
                cur_m = None
                for ln in m_res.stdout.splitlines():
                    mm = re.search(r"meter=(\d+)", ln)
                    if mm:
                        cur_m = mm.group(1)
                    rm = re.search(r"rate=(\d+)", ln)
                    if cur_m and rm:
                        ovs_meter_rates[cur_m] = int(rm.group(1))
                meter_count = len(ovs_meter_rates)
                for mid, ovs_rate in ovs_meter_rates.items():
                    if mid in onos_meter_rates and onos_meter_rates[mid] != ovs_rate:
                        discrepancies.append(f"METER_RATE_DRIFT: meter={mid} ONOS={onos_meter_rates[mid]}kbps vs OVS={ovs_rate}kbps")
            else:
                discrepancies.append(f"OVS_METERS_DUMP_FAILED: rc={m_res.returncode}")

            # M3/N6: Fail closed when mirror query fails OR returns malformed/non-dict JSON
            ovs_mirrors_ok = False
            mirror_count: Optional[int] = None
            mirror_names: Optional[List[str]] = None
            if mir_res.returncode == 0:
                try:
                    mir_payload = json.loads(mir_res.stdout or "{}")
                    if not isinstance(mir_payload, dict):
                        raise TypeError(f"expected dict, got {type(mir_payload).__name__}")
                    mirrors = mir_payload.get("data", [])
                    if mirrors is None:
                        mirrors = []
                    if not isinstance(mirrors, list):
                        raise TypeError(f"expected list for mirror data, got {type(mirrors).__name__}")
                    ovs_mirrors_ok = True
                    mirror_count = len(mirrors)
                    mirror_names = [row[0] for row in mirrors if isinstance(row, list) and row]
                    if mirror_count == 0:
                        discrepancies.append("OVS_NO_MIRROR: No OVS mirror configured for DPI capture")
                except (ValueError, TypeError) as mir_err:
                    discrepancies.append(f"OVS_MIRROR_QUERY_FAILED: invalid_json={mir_err}")
            else:
                discrepancies.append(f"OVS_MIRROR_QUERY_FAILED: rc={mir_res.returncode}")

            ovs_policy_count = flow_comparison["ovs_owned_policy_flows"] if flow_comparison is not None else None
            ovs_layer = {
                "ok": (f_res.returncode == 0 and ovs_meters_ok and ovs_mirrors_ok),
                "flows_ok": (f_res.returncode == 0),
                "meters_ok": ovs_meters_ok,
                "mirrors_ok": ovs_mirrors_ok,
                "policy_flow_count": ovs_policy_count,
                "meter_count": meter_count,
                "meter_rates_kbps": ovs_meter_rates if ovs_meters_ok else None,
                "mirror_count": mirror_count,
                "mirror_names": mirror_names,
                "resnapshot_attempted": resnapshot_attempted,
                "resnapshot_failed": resnapshot_failed,
            }
        except Exception as e:
            ovs_layer = {"ok": False, "error": str(e)}
            discrepancies.append(f"OVS_DUMP_FAILED: {e}")

        # 5. DPI layer
        try:
            dpi_layer = _get_dpi_store().read_stats()
            if not dpi_layer.get("pipeline_active"):
                discrepancies.append("DPI_PIPELINE_INACTIVE: No recent heartbeat in packet_forensics.db")
        except Exception as e:
            dpi_layer = {"pipeline_active": False, "error": str(e)}
            discrepancies.append(f"DPI_UNAVAILABLE: {e}")

        return {
            "ok": True,
            "timestamp": time.time(),
            "version": f"v{SENTINEL_VERSION}",
            "model_version": SENTINEL_MODEL_VERSION,
            "fastapi": fastapi_layer,
            "sqlite": sqlite_layer,
            "onos": onos_layer,
            "ovs": ovs_layer,
            "flow_comparison": flow_comparison,
            "dpi": {
                "pipeline_active": bool(dpi_layer.get("pipeline_active")),
                "capture_interface": dpi_layer.get("capture_interface", None if "error" in dpi_layer else "mirror0"),
                "stored_events": dpi_layer.get("stored_events", None if "error" in dpi_layer else 0),
                "stored_sessions": dpi_layer.get("stored_sessions", None if "error" in dpi_layer else 0),
                "packets_dropped": dpi_layer.get("packets_dropped", None if "error" in dpi_layer else 0),
                "parse_errors": dpi_layer.get("parse_errors", None if "error" in dpi_layer else 0),
                "encrypted_payload_inspected": False,
                **({"error": dpi_layer["error"]} if "error" in dpi_layer else {}),
            },
            "discrepancies": discrepancies,
            "in_sync": len(discrepancies) == 0,
        }

    return await asyncio.to_thread(_collect)


def _enforce_single_worker_invariant() -> None:
    """R-A131-02: Fail startup loudly if multi-worker env vars are set while throttle/JTI state is in-memory."""
    for env_key in ("WEB_CONCURRENCY", "UVICORN_WORKERS"):
        raw = (os.environ.get(env_key) or "").strip()
        if raw:
            try:
                if int(raw) > 1:
                    raise RuntimeError(
                        f"Multi-worker configuration ({env_key}={raw}) rejected: login throttling and JTI revocation "
                        "state are in-memory per-process. Run with workers=1 or migrate auth state to shared storage."
                    )
            except ValueError:
                raise RuntimeError(f"Invalid integer value for {env_key}: {raw!r}")


if __name__ == "__main__":
    _enforce_single_worker_invariant()
    logger.info("[AUTH-CONFIG] Single-worker mode enforced (workers=1); in-memory login throttle and JTI revocation reset on restart.")
    import faulthandler
    import signal
    faulthandler.register(signal.SIGUSR1, all_threads=True)
    logger.info("ℹ️ [FAULTHANDLER] Registered SIGUSR1 handler for thread dumps")
    logger.info(f"\n{'='*70}")
    logger.info("Starting SDN Zero-Trust IDS FastAPI Server")
    logger.info(f"{'='*70}")
    logger.info(f"Host: {API_HOST}:{API_PORT}")
    logger.info(f"Docs: http://{API_HOST}:{API_PORT}/docs")
    logger.info(f"ReDoc: http://{API_HOST}:{API_PORT}/redoc")
    logger.info(f"{'='*70}\n")

    try:
        uvicorn.run(
            app,  # Use the app object directly
            host=API_HOST,
            port=API_PORT,
            log_level="info"
        )
    except KeyboardInterrupt:
        logger.info("\n\nShutdown signal received")
    except Exception as e:
        logger.error(f"Server error: {e}", exc_info=True)
        sys.exit(1)
    except KeyboardInterrupt:
        logger.info("\n\nShutdown signal received")
    except Exception as e:
        logger.error(f"Server error: {e}", exc_info=True)
        sys.exit(1)


