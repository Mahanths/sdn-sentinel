import os
import csv
import time
import logging
from datetime import datetime, timezone
import uuid
import queue
import threading

logger = logging.getLogger(__name__)

class DatasetExporter:
    _instance = None

    def __new__(cls, *args, **kwargs):
        if cls._instance is None:
            cls._instance = super().__new__(cls)
            cls._instance._init()
        return cls._instance

    def _init(self):
        self.output_dir = "/home/mahanth-s/sdnproject/runtime_dataset/csv"
        os.makedirs(self.output_dir, exist_ok=True)
        
        self.recording = False
        self.session = "BENIGN_SESSION"
        self.session_uuid = str(uuid.uuid4())
        self.traffic_label = "BENIGN"
        self.attack_type = "NONE"
        
        self.rows_written = 0
        self.rows_failed = 0
        self.bytes_written = 0
        self.last_write = None
        
        self.exporter_version = "v1"
        self.pipeline_version = "v4.2"
        self.feature_version = "40"
        
        self.csv_headers = [
            "Timestamp", "HumanTimestamp", "SessionUUID",
            "CaptureSession", "TrafficLabel", "AttackType",
            "SrcIP", "DstIP", "SrcPort", "DstPort", "Protocol", "FlowID",
            "Prediction", "Confidence", "TrustScore"
        ] + [f"Feature{str(i).zfill(2)}" for i in range(1, 41)]
        
        # Wave 5: Bounded queue to prevent thread explosion & memory leaks
        self.queue = queue.Queue(maxsize=10000)
        self._worker_thread = threading.Thread(target=self._writer_worker, daemon=True)
        self._worker_thread.start()

    def config(self, session=None, traffic_label=None, attack_type=None, recording=None):
        if session is not None and session != self.session:
            self.session = session
            self.session_uuid = str(uuid.uuid4())
        if traffic_label is not None:
            self.traffic_label = traffic_label
        if attack_type is not None:
            self.attack_type = attack_type
        if recording is not None:
            self.recording = recording
            
    def get_status(self):
        return {
            "recording": self.recording,
            "session": self.session,
            "traffic_label": self.traffic_label,
            "attack_type": self.attack_type,
            "rows_written": self.rows_written,
            "rows_failed": self.rows_failed,
            "bytes_written": self.bytes_written,
            "current_csv": self._get_current_filename(),
            "last_write": self.last_write
        }

    def _get_current_filename(self):
        return f"{self.session.lower()}.csv"

    def _get_current_filepath(self):
        return os.path.join(self.output_dir, self._get_current_filename())
        
    def _parse_flow_id(self, flow_id):
        # Fallback values
        src_ip = "UNKNOWN"
        dst_ip = "UNKNOWN"
        src_port = "UNKNOWN"
        dst_port = "UNKNOWN"
        proto = "UNKNOWN"
        
        # flow_id is typically IP-IP:PORT-PROTO like 1.1.1.1-10.10.10.103:38942-6
        try:
            if "-" in flow_id and ":" in flow_id:
                parts = flow_id.split("-")
                if len(parts) >= 3:
                    proto = parts[-1]
                    ips_ports = "-".join(parts[:-1])
                    if "-" in ips_ports:
                        ip_part, dst_part = ips_ports.split("-", 1)
                        src_ip = ip_part
                        if ":" in dst_part:
                            dst_ip, src_port = dst_part.split(":", 1)
        except Exception as e:
            pass
            
        return src_ip, dst_ip, src_port, dst_port, proto

    def export(self, features: list, flow_id: str, src_ip=None, dst_ip=None, src_port=None, dst_port=None, protocol=None, prediction: str = "N/A", confidence: float = 0.0, trust_score: float = 0.0):
        if not self.recording:
            return
            
        if len(features) != 40:
            self.rows_failed += 1
            return
            
        try:
            parsed_src_ip, parsed_dst_ip, parsed_src_port, parsed_dst_port, parsed_proto = self._parse_flow_id(flow_id)
            final_src_ip = src_ip if src_ip is not None else parsed_src_ip
            final_dst_ip = dst_ip if dst_ip is not None else parsed_dst_ip
            final_src_port = src_port if src_port is not None else parsed_src_port
            final_dst_port = dst_port if dst_port is not None else parsed_dst_port
            final_proto = protocol if protocol is not None else parsed_proto
            
            epoch_time = time.time()
            human_time = datetime.fromtimestamp(epoch_time, tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%S.%f")[:-3]
            
            row = [
                epoch_time, human_time, self.session_uuid,
                self.session, self.traffic_label, self.attack_type,
                final_src_ip, final_dst_ip, final_src_port, final_dst_port, final_proto, flow_id,
                prediction, confidence, trust_score
            ] + list(features)
            
            # Non-blocking enqueue to avoid stalling predict_vector under load
            self.queue.put_nowait(row)
        except queue.Full:
            logger.warning("DatasetExporter queue is full (max 10000). Dropping CSV row to preserve ML latency.")
            self.rows_failed += 1
        except Exception as e:
            logger.error(f"DatasetExporter failed to enqueue row: {e}")
            self.rows_failed += 1

    def _writer_worker(self):
        """Single background daemon thread to process the export queue."""
        while True:
            try:
                row = self.queue.get()
                
                filepath = self._get_current_filepath()
                file_exists = os.path.isfile(filepath)
                
                with open(filepath, 'a', newline='') as f:
                    writer = csv.writer(f)
                    if not file_exists:
                        writer.writerow(self.csv_headers)
                    writer.writerow(row)
                    
                    self.bytes_written += sum(len(str(x)) for x in row) + len(row)
                
                # We pull from row to accurately log time
                human_time = row[1] 
                self.rows_written += 1
                self.last_write = human_time
                self.queue.task_done()
                
            except Exception as e:
                logger.error(f"DatasetExporter background worker failed to write row: {e}")
                self.rows_failed += 1

# Global singleton
exporter = DatasetExporter()
