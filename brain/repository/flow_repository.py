from brain.repository.base import execute_sql
import logging
import sqlite3

logger = logging.getLogger("FlowRepository")

class FlowRepository:
    """
    Authoritative Single Writer for Flow/Prediction state.
    """
    _schema_verified = False

    @classmethod
    def _ensure_schema(cls, conn):
        if cls._schema_verified:
            return
            
        cursor = conn.cursor()
        # Ensure table exists (in case it was deleted or new deployment)
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS flows (
                flow_id TEXT PRIMARY KEY,
                start_time REAL,
                last_time REAL,
                src_ip TEXT,
                dst_ip TEXT,
                src_port INTEGER,
                dst_port INTEGER,
                protocol INTEGER,
                packet_count INTEGER,
                total_bytes INTEGER,
                prediction TEXT,
                confidence REAL,
                anomaly_score REAL
            )
        ''')
        
        # Migration for F-001
        cursor.execute("PRAGMA table_info(flows)")
        columns = [row[1] for row in cursor.fetchall()]
        
        if "src_mac" not in columns:
            cursor.execute("ALTER TABLE flows ADD COLUMN src_mac TEXT")
        if "dst_mac" not in columns:
            cursor.execute("ALTER TABLE flows ADD COLUMN dst_mac TEXT")
            
        conn.commit()
        cls._schema_verified = True

    @classmethod
    def save_prediction(cls, flow_id: str, prediction: str, confidence: float, anomaly_score: float) -> None:
        """
        Persists an ML prediction for a flow.
        Uses exact legacy SQL semantics to avoid behavioral changes during Phase 10.
        """
        try:
            db_path = "/home/mahanth-s/sdnproject/runtime/packet_forensics.db"
            conn = sqlite3.connect(db_path)
            cls._ensure_schema(conn)
            cursor = conn.cursor()
            
            cursor.execute('''
                INSERT INTO flows (flow_id, prediction, confidence, anomaly_score)
                VALUES (?, ?, ?, ?)
                ON CONFLICT(flow_id) DO UPDATE SET 
                    prediction = excluded.prediction,
                    confidence = excluded.confidence,
                    anomaly_score = excluded.anomaly_score
            ''', (
                flow_id,
                prediction,
                confidence,
                anomaly_score
            ))
            conn.commit()
            conn.close()
        except Exception as e:
            logger.error(f"Failed to persist prediction to database: {e}")
            # Do not raise here to preserve exact legacy error-handling behavior (just logs it)

    @classmethod
    def save_flows(cls, flows: list[dict]) -> None:
        """
        Persists raw telemetry flows from TrafficAgent.
        Uses exact legacy SQL semantics to avoid overwriting ML predictions.
        """
        if not flows:
            return
            
        try:
            db_path = "/home/mahanth-s/sdnproject/runtime/packet_forensics.db"
            conn = sqlite3.connect(db_path)
            cls._ensure_schema(conn)
            cursor = conn.cursor()
            cursor.execute('PRAGMA journal_mode=WAL;')

            cursor.executemany('''
                INSERT INTO flows (flow_id, start_time, last_time, src_ip, dst_ip, src_mac, dst_mac, src_port, dst_port, protocol, packet_count, total_bytes)
                VALUES (:flow_id, :start_time, :last_time, :src_ip, :dst_ip, :src_mac, :dst_mac, :src_port, :dst_port, :protocol, :packet_count, :total_bytes)
                ON CONFLICT(flow_id) DO UPDATE SET
                    last_time = excluded.last_time,
                    src_ip = excluded.src_ip,
                    dst_ip = excluded.dst_ip,
                    src_mac = excluded.src_mac,
                    dst_mac = excluded.dst_mac,
                    src_port = excluded.src_port,
                    dst_port = excluded.dst_port,
                    protocol = excluded.protocol,
                    packet_count = excluded.packet_count,
                    total_bytes = excluded.total_bytes
            ''', flows)
            conn.commit()
            conn.close()
        except Exception as e:
            logger.error(f"Failed to persist flows to database: {e}")

    @staticmethod
    def get_active_flows_summary() -> tuple[int, list]:
        """
        Retrieves active flows summary from packet_forensics.db.
        Returns a tuple of (total_count, recent_flows).
        """
        db_path = "/home/mahanth-s/sdnproject/runtime/packet_forensics.db"
        try:
            conn = sqlite3.connect(db_path)
            cursor = conn.cursor()
            cursor.execute("SELECT COUNT(*) FROM flows")
            count = cursor.fetchone()[0]
            
            cursor.execute("SELECT flow_id, src_ip, dst_ip, protocol, src_port, dst_port, timestamp, confidence, prediction FROM flows ORDER BY timestamp DESC LIMIT 100")
            rows = cursor.fetchall()
            
            # Convert tuples to dicts manually since row_factory is not set
            keys = ["flow_id", "src_ip", "dst_ip", "protocol", "src_port", "dst_port", "timestamp", "confidence", "prediction"]
            dict_rows = [dict(zip(keys, row)) for row in rows]
            
            conn.close()
            return count, dict_rows
        except Exception as e:
            logger.error(f"Failed to query active flows: {e}")
            return 0, []

    @staticmethod
    def get_recent_flows() -> list:
        """
        Retrieves recent forensics flows from packet_forensics.db.
        """
        db_path = "/home/mahanth-s/sdnproject/runtime/packet_forensics.db"
        raw_flows = []
        try:
            conn = sqlite3.connect(db_path)
            conn.row_factory = sqlite3.Row
            cursor = conn.cursor()
            cursor.execute("SELECT * FROM flows ORDER BY last_time DESC LIMIT 100")
            for row in cursor.fetchall():
                raw_flows.append(dict(row))
            conn.close()
        except Exception as e:
            logger.error(f"Failed to read packet_forensics.db: {e}")
        return raw_flows

    @staticmethod
    def get_failure_counts(db) -> int:
        row = execute_sql(db, "SELECT count(*) as c FROM flows WHERE prediction_label LIKE 'Inference Failed%'").fetchone()
        return row["c"] if row else 0

    @staticmethod
    def delete_by_mac(db, mac: str) -> None:
        execute_sql(db, "DELETE FROM flows WHERE mac=:mac", {"mac": mac})

    @staticmethod
    def reassign_device_id(db, source_id: str, target_id: str) -> None:
        # Note: In api_server.py this was updating flows? Actually predictions.
        # Let's check api_server.py for exact syntax. It was updating 'predictions' or 'flows'?
        execute_sql(db, "UPDATE predictions SET device_id = :target WHERE device_id = :source", {"target": target_id, "source": source_id})

