import sqlite3
import pytest
import os
import time
from sqlalchemy import create_engine
from db.models import Host
from brain.repository.host_repository import HostRepository, VersionConflictError

@pytest.fixture
def db_conn():
    engine = create_engine('sqlite:///:memory:')
    
    # Create the modern schema (post-migration)
    conn = engine.raw_connection()
    cursor = conn.cursor()
    cursor.execute("""
        CREATE TABLE endpoints (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            host_uuid VARCHAR UNIQUE,
            mac VARCHAR UNIQUE,
            environment VARCHAR DEFAULT 'PRODUCTION',
            discovery_method VARCHAR DEFAULT 'LEGACY',
            ip VARCHAR,
            hostname VARCHAR,
            vendor VARCHAR,
            trust_score FLOAT DEFAULT 70.0,
            lifecycle_state VARCHAR DEFAULT 'initializing',
            enforcement_state VARCHAR DEFAULT 'normal',
            version INTEGER DEFAULT 1,
            execution_id VARCHAR,
            os VARCHAR DEFAULT 'Unknown',
            manual_action VARCHAR,
            entity_type VARCHAR DEFAULT 'host',
            enrollment_source VARCHAR,
            packet_count INTEGER DEFAULT 0,
            byte_count INTEGER DEFAULT 0,
            flow_count INTEGER DEFAULT 0,
            last_seen FLOAT DEFAULT 0.0,
            created_at FLOAT DEFAULT 0.0,
            updated_at FLOAT DEFAULT 0.0,
            alias VARCHAR,
            owner VARCHAR,
            tag VARCHAR,
            notes TEXT,
            favorite BOOLEAN DEFAULT 0,
            pinned BOOLEAN DEFAULT 0,
            department VARCHAR,
            location VARCHAR,
            purpose VARCHAR,
            serial_number VARCHAR,
            asset_id VARCHAR,
            manual_icon VARCHAR,
            is_sdn BOOLEAN DEFAULT 0,
            sdn_mode VARCHAR,
            manual_override BOOLEAN DEFAULT 0,
            enforcement_locked BOOLEAN DEFAULT 0,
            override_type VARCHAR,
            override_timestamp VARCHAR,
            override_reason VARCHAR,
            device_type VARCHAR DEFAULT 'Unknown',
            port_confidence VARCHAR DEFAULT 'HIGH',
            visibility VARCHAR DEFAULT 'DIRECT',
            is_uplink BOOLEAN DEFAULT 0,
            telemetry_confidence FLOAT DEFAULT 0.0,
            trust_history VARCHAR DEFAULT '[]',
            behavior_profile VARCHAR DEFAULT '{}',
            device_reputation FLOAT DEFAULT 0.0,
            validated_flows INTEGER DEFAULT 0,
            last_attack VARCHAR,
            initializing_reason VARCHAR DEFAULT 'Initializing telemetry...'
        )
    """)
    cursor.execute("""
        CREATE TABLE enforcement_history (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            mac VARCHAR,
            action VARCHAR,
            status VARCHAR,
            timestamp FLOAT,
            tx_id VARCHAR,
            details TEXT
        )
    """)
    conn.commit()
    
    yield engine.connect()
    conn.close()


def test_discover_ip(db_conn):
    uuid = HostRepository.discover_ip(db_conn, None, "10.10.10.100")
    assert uuid is not None
    
    row = HostRepository.query(db_conn, uuid)
    assert row is not None
    assert row["ip"] == "10.10.10.100"
    assert row["mac"] is None
    assert row["version"] == 1
    assert row["lifecycle_state"] == "DISCOVERED"

def test_resolve_mac_optimistic_concurrency(db_conn):
    uuid = HostRepository.discover_ip(db_conn, None, "10.10.10.101")
    
    # Try resolving MAC with correct expected_version=1
    HostRepository.resolve_mac(db_conn, uuid, expected_version=1, mac="AA:BB:CC:DD:EE:FF")
    row = HostRepository.query(db_conn, uuid)
    assert row["mac"] == "aa:bb:cc:dd:ee:ff"
    assert row["version"] == 2
    assert row["lifecycle_state"] == "QUALIFIED"

    # Try updating metadata with old version (simulated concurrency conflict)
    with pytest.raises(VersionConflictError):
        HostRepository.update_metadata(db_conn, uuid, expected_version=1, metadata={"hostname": "ConflictHost"})
        
    # Check that it rolled back/didn't update
    row = HostRepository.query(db_conn, uuid)
    assert row["hostname"] is None
    assert row["version"] == 2

def test_apply_policy(db_conn):
    uuid = HostRepository.discover_ip(db_conn, None, "10.10.10.102")
    HostRepository.resolve_mac(db_conn, uuid, expected_version=1, mac="00:11:22:33:44:55")
    
    # version is now 2
    HostRepository.apply_policy(
        db_conn, uuid, expected_version=2, action="blocked", tx_id="tx-1234", 
        journal_entry={"action": "blocked", "status": "REQUESTED"}
    )
    
    row = HostRepository.query(db_conn, uuid)
    assert row["manual_action"] == "blocked"
    assert row["version"] == 3
    assert row["execution_id"] == "tx-1234"
    
    # Verify journal entry
    cursor = db_conn.connection.cursor()
    cursor.execute("SELECT mac, action, status, tx_id FROM enforcement_history WHERE tx_id='tx-1234'")
    history = cursor.fetchone()
    assert history[0] == "00:11:22:33:44:55"
    assert history[1] == "blocked"
    assert history[2] == "REQUESTED"
    assert history[3] == "tx-1234"


def test_update_metadata_rejects_security_and_trust_fields(db_conn):
    uuid = HostRepository.discover_ip(db_conn, None, "10.10.10.105")
    HostRepository.resolve_mac(db_conn, uuid, expected_version=1, mac="AA:BB:CC:11:22:33")

    # Safe asset metadata keys succeed and increment version
    HostRepository.update_metadata(db_conn, uuid, expected_version=2, metadata={"alias": "WebServer", "owner": "SecOps"})
    row = HostRepository.query(db_conn, uuid)
    assert row["alias"] == "WebServer"
    assert row["owner"] == "SecOps"
    assert row["version"] == 3

    # Non-authoritative security/trust keys must fail closed without mutating SQLite
    forbidden_payloads = [
        {"trust_score": 15.0},
        {"enforcement_state": "blocked"},
        {"trust_history": "[{\"score\": 10}]"},
        {"lifecycle_state": "blocked"},
        {"manual_action": "blocked"},
        {"manual_override": True},
        {"version": 99},
        {"enrollment_source": "java_sync"},
        {"alias": "ValidKey", "trust_score": 99.0},
    ]
    for bad_payload in forbidden_payloads:
        with pytest.raises(ValueError):
            HostRepository.update_metadata(db_conn, uuid, expected_version=3, metadata=bad_payload)

    after = HostRepository.query(db_conn, uuid)
    assert after["version"] == 3
    assert after["alias"] == "WebServer"
