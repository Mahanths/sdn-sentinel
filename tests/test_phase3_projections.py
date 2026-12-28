import pytest
import time
from unittest.mock import patch, MagicMock
import sqlalchemy

try:
    from brain.api_server import SOCStore, get_db_context
    from brain.repository.host_repository import HostRepository
    from db.database import Base
    import db.models
    from brain.projections import ProjectionService, HostProjection
    deps_loaded = True
except ImportError as e:
    deps_loaded = False
    print(f"Skipping tests due to import error: {e}")

@pytest.fixture
def mock_db():
    if not deps_loaded:
        pytest.skip("Dependencies failed to load")
    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker
    test_engine = create_engine('sqlite:///:memory:')
    Base.metadata.create_all(test_engine)
    TestSession = sessionmaker(bind=test_engine)
    return TestSession()

@pytest.fixture
def mock_services():
    if not deps_loaded:
        pytest.skip("Dependencies failed to load")
    trust_engine = MagicMock()
    trust_engine.get_trust_history.return_value = []
    trust_engine.get_behavior_profile.return_value = {}
    
    metrics_registry = MagicMock()
    metrics_registry.get_metrics.return_value = {"packet_count": 100, "byte_count": 5000.0, "flow_count": 10}
    
    return trust_engine, metrics_registry

@pytest.fixture
def mock_soc_store(mock_db, mock_services, tmp_path):
    if not deps_loaded:
        pytest.skip()
    trust_engine, metrics_registry = mock_services
    
    with patch('brain.api_server.get_db_context') as mock_ctx:
        mock_ctx.return_value.__enter__.return_value = mock_db
        store = SOCStore(journal_path=str(tmp_path / "journal.json"))
        # Override the projection service with our mocked engines
        store.projection_service = ProjectionService(HostRepository, trust_engine, metrics_registry)
        store.trust_engine = trust_engine
        return store

@pytest.mark.skipif(not deps_loaded, reason="Deps failed")
def test_p1_repository_changes(mock_soc_store, mock_db):
    """P1: Repository changes -> Projection changes -> DTO version increments"""
    mac = "00:11:22:33:44:55"
    host_uuid = HostRepository.discover_ip(mock_db, mac, ip="192.168.1.5")
    HostRepository.resolve_mac(mock_db, host_uuid, expected_version=1, mac=mac)
    mock_db.commit()
    
    with patch('brain.api_server.get_db_context') as mock_ctx:
        mock_ctx.return_value.__enter__.return_value = mock_db
        dto_before = mock_soc_store.get_projection(mac)
    assert dto_before.version == 2
    assert dto_before.trust_score is None
    assert dto_before.enforcement_state is None

    # Security keys must be rejected by HostRepository.update_metadata
    with pytest.raises(ValueError):
        HostRepository.update_metadata(mock_db, host_uuid, expected_version=2, metadata={"trust_score": 95.0})

    # Mutate repo via safe asset metadata
    HostRepository.update_metadata(mock_db, host_uuid, expected_version=2, metadata={"alias": "UpdatedHost"})
    mock_db.commit()
    
    with patch('brain.api_server.get_db_context') as mock_ctx:
        mock_ctx.return_value.__enter__.return_value = mock_db
        dto_after = mock_soc_store.get_projection(mac)
        
    assert dto_after.version == 3
    assert dto_after.alias == "UpdatedHost"
    assert dto_after.trust_score is None
    assert dto_after.enforcement_state is None

@pytest.mark.skipif(not deps_loaded, reason="Deps failed")
def test_p2_metrics_change_only(mock_soc_store, mock_db, mock_services):
    """P2: Metrics change only -> Projection updates metrics -> Repository version unchanged"""
    mac = "AA:BB:CC:DD:EE:FF"
    host_uuid = HostRepository.discover_ip(mock_db, mac, ip="10.0.0.1")
    HostRepository.resolve_mac(mock_db, host_uuid, expected_version=1, mac=mac)
    mock_db.commit()
    
    trust_engine, metrics_registry = mock_services
    
    with patch('brain.api_server.get_db_context') as mock_ctx:
        mock_ctx.return_value.__enter__.return_value = mock_db
        dto_before = mock_soc_store.get_projection(mac)
        
    assert dto_before.packet_count == 100
    assert dto_before.version == 2
    
    # Mutate metrics registry
    metrics_registry.get_metrics.return_value = {"packet_count": 200, "byte_count": 10000.0, "flow_count": 20}
    
    # Invalidate cache manually since repository didn't change (this would happen on a read or metric tick)
    if mac in mock_soc_store.devices:
        del mock_soc_store.devices[mac]
        
    with patch('brain.api_server.get_db_context') as mock_ctx:
        mock_ctx.return_value.__enter__.return_value = mock_db
        dto_after = mock_soc_store.get_projection(mac)
        
    assert dto_after.packet_count == 200
    assert dto_after.version == 2 # Repository version is unchanged

@pytest.mark.skipif(not deps_loaded, reason="Deps failed")
def test_p3_trust_changes(mock_soc_store, mock_db, mock_services):
    """P3: Trust changes -> Projection updates trust only -> No repository mutation"""
    mac = "11:11:11:11:11:11"
    host_uuid = HostRepository.discover_ip(mock_db, mac, ip="172.16.0.5")
    HostRepository.resolve_mac(mock_db, host_uuid, expected_version=1, mac=mac)
    mock_db.commit()
    
    trust_engine, metrics_registry = mock_services
    
    # First, test pure trust history changes that don't trigger SQL writes
    trust_engine.get_trust_history.return_value = [{"score": 70, "timestamp": 12345}]
    
    with patch('brain.api_server.get_db_context') as mock_ctx:
        mock_ctx.return_value.__enter__.return_value = mock_db
        dto1 = mock_soc_store.get_projection(mac)
        
    assert len(dto1.trust_history) == 1
    
    # Mutate trust history
    trust_engine.get_trust_history.return_value = [{"score": 70, "timestamp": 12345}, {"score": 80, "timestamp": 12346}]
    
    if mac in mock_soc_store.devices:
        del mock_soc_store.devices[mac]
        
    with patch('brain.api_server.get_db_context') as mock_ctx, patch.object(mock_db, 'execute', wraps=mock_db.execute) as spy_execute:
        mock_ctx.return_value.__enter__.return_value = mock_db
        dto2 = mock_soc_store.get_projection(mac)
        
        # Ensure only SELECT was performed
        for call in spy_execute.call_args_list:
            query = str(call[0][0]).lower()
            assert query.startswith("select")
            
    assert len(dto2.trust_history) == 2
    assert dto2.version == dto1.version



@pytest.mark.skipif(not deps_loaded, reason="Deps failed")
def test_p5_repository_commit_invalidation(mock_soc_store, mock_db):
    """P5: Repository commit -> Projection invalidated -> New DTO built"""
    mac = "33:33:33:33:33:33"
    host_uuid = HostRepository.discover_ip(mock_db, mac, ip="192.168.1.100")
    HostRepository.resolve_mac(mock_db, host_uuid, expected_version=1, mac=mac)
    mock_db.commit()
    
    with patch('brain.api_server.get_db_context') as mock_ctx:
        mock_ctx.return_value.__enter__.return_value = mock_db
        dto1 = mock_soc_store.get_projection(mac)
        
        HostRepository.update_metadata(mock_db, host_uuid, expected_version=2, metadata={"notes": "Reviewed"})
        mock_db.commit()
        
        with patch.object(mock_soc_store.projection_service, 'build_projection', wraps=mock_soc_store.projection_service.build_projection) as spy_build:
            dto2 = mock_soc_store.get_projection(mac)
            assert spy_build.call_count == 1
            
    assert dto1.version < dto2.version
    assert dto1.notes != "Reviewed"
    assert dto2.notes == "Reviewed"
    assert dto2.trust_score is None


@pytest.mark.skipif(not deps_loaded, reason="Deps failed")
def test_p6_unknown_trust_preserved_as_none_not_zero(mock_soc_store, mock_db):
    """Unknown trust must never be coerced to 0.0 or defaulted to 'normal' enforcement."""
    direct = HostProjection(mac="44:44:44:44:44:44")
    assert direct.trust_score is None
    assert direct.enforcement_state is None

    mac = "44:44:44:44:44:44"
    host_uuid = HostRepository.discover_ip(mock_db, mac, ip="10.10.10.99")
    HostRepository.resolve_mac(mock_db, host_uuid, expected_version=1, mac=mac)
    mock_db.commit()

    with patch('brain.api_server.get_db_context') as mock_ctx:
        mock_ctx.return_value.__enter__.return_value = mock_db
        single = mock_soc_store.projection_service.build_projection(mac)
        all_projs = mock_soc_store.projection_service.build_all_projections()

    assert single is not None
    assert single.trust_score is None
    assert single.enforcement_state is None
    matched = [p for p in all_projs if p.mac == mac]
    assert len(matched) == 1
    assert matched[0].trust_score is None
    assert matched[0].enforcement_state is None
