import sqlalchemy
import pytest
import time
import json
from unittest.mock import patch, MagicMock

# Attempt to load dependencies gracefully
try:
    from brain.api_server import app, SOCStore, get_db_context, dpid_to_mac
    from brain.repository.host_repository import HostRepository
    from db.database import Base, engine, SessionLocal
    from db.models import Host
    from brain.trust_engine import TrustEngine
    from brain.monitoring.metrics import host_metrics_registry
    deps_loaded = True
except ImportError as e:
    deps_loaded = False
    print(f"Skipping tests due to import error: {e}")

@pytest.fixture
def mock_soc_store(tmp_path):
    if not deps_loaded:
        pytest.skip("Dependencies failed to load")
    store = SOCStore(journal_path=str(tmp_path / "journal.json"))
    return store

@pytest.fixture
def mock_db():
    if not deps_loaded:
        pytest.skip("Dependencies failed to load")
    # Setup in-memory sqlite
    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker
    test_engine = create_engine('sqlite:///:memory:')
    
    # We must create all tables
    from db.database import Base
    import db.models
    Base.metadata.create_all(test_engine)
    
    TestSession = sessionmaker(bind=test_engine)
    return TestSession()

@pytest.mark.skipif(not deps_loaded, reason="Dependencies failed to load")
def test_j1_cache_reconstruction(mock_soc_store, mock_db, tmp_path):
    """
    J1: Cache destruction and reconstruction test.
    Capture authoritative state + DTO, destroy cache, hydrate, compare.
    """
    mac = "00:11:22:33:44:55"
    ip = "192.168.1.5"
    
    # Setup initial state - Verify complete lifecycle as mandated by Phase 11
    host_uuid = HostRepository.discover_ip(mock_db, mac, ip)
    
    # Verify DISCOVERED state and version 1
    repo_discovered = mock_db.execute(sqlalchemy.text("SELECT version, lifecycle_state FROM endpoints WHERE host_uuid = :uuid"), {"uuid": host_uuid}).fetchone()
    assert repo_discovered[0] == 1
    assert repo_discovered[1] == 'DISCOVERED'
    
    HostRepository.resolve_mac(mock_db, host_uuid, expected_version=1, mac=mac)
    
    # Verify QUALIFIED state and version 2
    repo_qualified = mock_db.execute(sqlalchemy.text("SELECT version, lifecycle_state FROM endpoints WHERE host_uuid = :uuid"), {"uuid": host_uuid}).fetchone()
    assert repo_qualified[0] == 2
    assert repo_qualified[1] == 'QUALIFIED'
    
    # Verify update_metadata rejects non-authoritative trust_score writes
    with pytest.raises(ValueError):
        HostRepository.update_metadata(mock_db, host_uuid, expected_version=2, metadata={"trust_score": 80.0})

    # Seed authoritative ONOS-projected trust score directly for reconstruction parity,
    # and mutate legitimate asset metadata via update_metadata.
    mock_db.execute(sqlalchemy.text("UPDATE endpoints SET trust_score = 80.0 WHERE host_uuid = :uuid"), {"uuid": host_uuid})
    HostRepository.update_metadata(mock_db, host_uuid, expected_version=2, metadata={"alias": "GateIHost"})
    mock_db.commit()
    
    # Mock get_db_context to return our test db
    with patch('brain.api_server.get_db_context') as mock_ctx:
        mock_ctx.return_value.__enter__.return_value = mock_db
        
        # Call hydrate device to build the initial DTO
        dto_before = mock_soc_store.get_projection(mac)
        
        assert dto_before is not None
        assert dto_before.trust_score == 80.0
        
        # Read baseline repository values
        repo_baseline = mock_db.execute(sqlalchemy.text("SELECT version, execution_id FROM endpoints WHERE mac = :mac"), {"mac": mac}).fetchone()
        version_before = repo_baseline[0]
        exec_before = repo_baseline[1]

        # 1. Full cache destruction
        mock_soc_store.devices.clear()
        if hasattr(mock_soc_store, 'ip_device_map'): mock_soc_store.ip_device_map.clear()
        if hasattr(mock_soc_store, 'active_enforcement_flows'): mock_soc_store.active_enforcement_flows.clear()
        if hasattr(mock_soc_store, 'enforcement_journal'): mock_soc_store.enforcement_journal.clear()
        
        # Verify it's gone
        assert mac not in mock_soc_store.devices
        
        # 2. Reconstruct and Verify hydration never writes
        with patch.object(mock_db, 'execute', wraps=mock_db.execute) as spy_execute, \
             patch.object(mock_db, 'commit', wraps=mock_db.commit) as spy_commit, \
             patch.object(mock_db, 'rollback', wraps=mock_db.rollback) as spy_rollback:
            
            dto_after = mock_soc_store.get_projection(mac)
            
            # Ensure it only did SELECT
            for call in spy_execute.call_args_list:
                query = str(call[0][0]).lower()
                assert query.startswith("select"), f"Hydration triggered a mutation! {query}"
            
            assert spy_commit.call_count == 0, "Hydration triggered a commit!"
            assert spy_rollback.call_count == 0, "Hydration triggered a rollback!"
                
        # Compare DTOs
        
        assert dto_after.dict(exclude={"first_seen", "last_seen", "created_at", "updated_at", "last_activity"}) == dto_before.dict(exclude={"first_seen", "last_seen", "created_at", "updated_at", "last_activity"})
        assert dto_after.version == dto_before.version

        # 3. Verify Commit Version Doesn't Change & 4. Verify Execution IDs Don't Change
        repo_after = mock_db.execute(sqlalchemy.text("SELECT version, execution_id FROM endpoints WHERE mac = :mac"), {"mac": mac}).fetchone()
        assert repo_after[0] == version_before, "Version changed during hydration!"
        assert repo_after[1] == exec_before, "Execution ID changed during hydration!"

        # 5. Restart Reconstruction
        new_store = SOCStore(journal_path=str(tmp_path / "journal_new.json"))
        dto_after_restart = new_store.get_projection(mac)
        assert dto_after_restart.dict(exclude={"first_seen", "last_seen", "created_at", "updated_at", "last_activity"}) == dto_before.dict(exclude={"first_seen", "last_seen", "created_at", "updated_at", "last_activity"})

@pytest.mark.skipif(not deps_loaded, reason="Dependencies failed to load")
def test_j2_version_parity(mock_soc_store, mock_db):
    """
    J2: Version(cache) == Version(repository).
    """
    mac = "AA:BB:CC:DD:EE:FF"
    ip = "10.0.0.1"
    
    host_uuid = HostRepository.discover_ip(mock_db, mac, ip)
    HostRepository.resolve_mac(mock_db, host_uuid, expected_version=1, mac=mac)
    mock_db.commit()
    
    repo_host = mock_db.execute(sqlalchemy.text("SELECT version FROM endpoints WHERE host_uuid = :uuid"), {"uuid": host_uuid}).fetchone()
    repo_version = repo_host[0]
    
    with patch('brain.api_server.get_db_context') as mock_ctx:
        mock_ctx.return_value.__enter__.return_value = mock_db
        dto = mock_soc_store.get_projection(mac)
        
    assert dto.version == repo_version

@pytest.mark.skipif(not deps_loaded, reason="Dependencies failed to load")
def test_j3_rollback_isolation(mock_soc_store, mock_db):
    """
    J3: Rollback Isolation Test.
    Verify a failed transaction that rolls back the repository leaves the cache and DTO unchanged.
    """
    mac = "11:22:33:44:55:66"
    ip = "10.0.0.5"
    
    host_uuid = HostRepository.discover_ip(mock_db, mac, ip)
    HostRepository.resolve_mac(mock_db, host_uuid, expected_version=1, mac=mac)
    mock_db.execute(sqlalchemy.text("UPDATE endpoints SET trust_score = 70.0 WHERE host_uuid = :uuid"), {"uuid": host_uuid})
    HostRepository.update_metadata(mock_db, host_uuid, expected_version=2, metadata={"alias": "RollbackTarget"})
    mock_db.commit()
    
    with patch('brain.api_server.get_db_context') as mock_ctx:
        mock_ctx.return_value.__enter__.return_value = mock_db
        dto_before = mock_soc_store.get_projection(mac)
        
    # Simulate a transaction failure
    try:
        mock_db.execute(sqlalchemy.text("UPDATE endpoints SET trust_score = 10.0 WHERE host_uuid = :uuid"), {"uuid": host_uuid})
        raise Exception("Simulated transaction failure!")
        mock_db.commit()
    except Exception:
        mock_db.rollback()
        
    # Verify cache unchanged and repository rolled back
    repo_host = mock_db.execute(sqlalchemy.text("SELECT trust_score FROM endpoints WHERE host_uuid = :uuid"), {"uuid": host_uuid}).fetchone()
    assert repo_host[0] == 70.0 # From initial discover_host (70.0 is default in our code)
    
    with patch('brain.api_server.get_db_context') as mock_ctx:
        mock_ctx.return_value.__enter__.return_value = mock_db
        dto_after = mock_soc_store.get_projection(mac)
        
    assert dto_before.trust_score == dto_after.trust_score
    

    assert dto_before.dict(exclude={"first_seen", "last_seen", "created_at", "updated_at", "last_activity"}) == dto_after.dict(exclude={"first_seen", "last_seen", "created_at", "updated_at", "last_activity"})
