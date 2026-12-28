#!/usr/bin/env python3
"""
Real-time Telemetry Collection (G3 - Gap 3)
Integrates with Zeek, parses flows, extracts features, sends to ML brain

Features:
- Zeek JSON log parsing (live)
- Flow aggregation and correlation
- 8-feature extraction in real-time
- Batch processing for ML inference
- Integration with trust engine
"""

import json
import logging
import threading
import queue
from typing import Dict, List, Optional, Callable
from datetime import datetime
from pathlib import Path
from collections import defaultdict
import re

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)


class FlowAggregator:
    """Aggregate packets into flows"""
    
    def __init__(self, timeout_seconds: int = 30):
        self.flows: Dict[str, Dict] = {}
        self.timeout = timeout_seconds
    
    def get_flow_key(self, src_ip: str, dst_ip: str, src_port: int, 
                     dst_port: int, protocol: str) -> str:
        """Generate unique flow key"""
        return f"{src_ip}:{src_port}-{dst_ip}:{dst_port}:{protocol}"
    
    def add_packet(self, src_ip: str, dst_ip: str, src_port: int, dst_port: int,
                   protocol: str, packet_size: int, flags: str = ""):
        """Add packet to flow"""
        key = self.get_flow_key(src_ip, dst_ip, src_port, dst_port, protocol)
        
        if key not in self.flows:
            self.flows[key] = {
                "src_ip": src_ip,
                "dst_ip": dst_ip,
                "src_port": src_port,
                "dst_port": dst_port,
                "protocol": protocol,
                "packets": 0,
                "bytes": 0,
                "start_time": datetime.now(),
                "last_time": datetime.now(),
                "flags": set()
            }
        
        flow = self.flows[key]
        flow["packets"] += 1
        flow["bytes"] += packet_size
        flow["last_time"] = datetime.now()
        if flags:
            flow["flags"].add(flags)
    
    def get_completed_flows(self) -> List[Dict]:
        """Get flows that have timed out"""
        completed = []
        now = datetime.now()
        
        to_remove = []
        for key, flow in self.flows.items():
            elapsed = (now - flow["last_time"]).total_seconds()
            if elapsed > self.timeout:
                flow["duration"] = (flow["last_time"] - flow["start_time"]).total_seconds()
                flow["flags"] = list(flow["flags"]) if flow["flags"] else []
                completed.append(flow)
                to_remove.append(key)
        
        for key in to_remove:
            del self.flows[key]
        
        return completed


class FeatureExtractor:
    """Extract 8 features from raw flow data"""
    
    # The 8 features that our ML model uses
    FEATURES = [
        'duration',
        'bytes_fwd',
        'bytes_bwd',
        'packets_fwd',
        'packets_bwd',
        'flag_patterns',
        'idle_time',
        'protocol_type'
    ]
    
    @staticmethod
    def extract_features(raw_flow: Dict) -> Dict:
        """Extract 8 ML features from raw flow"""
        
        # Basic flow info
        src_ip = raw_flow.get('src_ip', '')
        dst_ip = raw_flow.get('dst_ip', '')
        
        # Count forward vs backward packets
        # Forward = src->dst, Backward = dst->src
        packets_fwd = raw_flow.get('packets_fwd', raw_flow.get('packets', 1) // 2)
        packets_bwd = raw_flow.get('packets_bwd', raw_flow.get('packets', 1) // 2)
        
        # Bytes forward/backward
        bytes_fwd = raw_flow.get('bytes_fwd', raw_flow.get('bytes', 0) // 2)
        bytes_bwd = raw_flow.get('bytes_bwd', raw_flow.get('bytes', 0) // 2)
        
        # Duration in seconds
        duration = raw_flow.get('duration', 0)
        if isinstance(duration, str):
            try:
                duration = float(duration)
            except:
                duration = 0
        
        # Flag patterns
        flags = raw_flow.get('flags', [])
        flag_score = len(flags) if isinstance(flags, (list, set)) else 0
        
        # Idle time (approximation)
        idle_time = raw_flow.get('idle_time', 0)
        
        # Protocol type (TCP=6, UDP=17)
        protocol = raw_flow.get('protocol', 'tcp')
        protocol_code = 6 if protocol.lower() == 'tcp' else 17
        
        return {
            'duration': max(0, duration),
            'bytes_fwd': max(0, bytes_fwd),
            'bytes_bwd': max(0, bytes_bwd),
            'packets_fwd': max(0, packets_fwd),
            'packets_bwd': max(0, packets_bwd),
            'flag_patterns': max(0, flag_score),
            'idle_time': max(0, idle_time),
            'protocol_type': protocol_code,
            # Additional fields for context
            'src_ip': src_ip,
            'dst_ip': dst_ip,
            'src_port': raw_flow.get('src_port', 0),
            'dst_port': raw_flow.get('dst_port', 0),
            'bytes_total': bytes_fwd + bytes_bwd,
            'packets_total': packets_fwd + packets_bwd
        }
    
    @staticmethod
    def validate_features(features: Dict) -> bool:
        """Check if features are valid"""
        required = ['duration', 'bytes_fwd', 'bytes_bwd', 'packets_fwd', 'packets_bwd']
        for feat in required:
            if feat not in features or features[feat] < 0:
                return False
        return True


class TelemetryCollector:
    """Collect telemetry from network traffic"""
    
    def __init__(self, zeek_log_path: str = "/opt/zeek/logs/current/conn.log"):
        self.zeek_log_path = zeek_log_path
        self.flow_aggregator = FlowAggregator()
        self.feature_extractor = FeatureExtractor()
        
        # Queue for flows to be processed
        self.flow_queue = queue.Queue(maxsize=10000)
        
        # Callbacks for processed flows
        self.callbacks: List[Callable] = []
        
        self.running = False
        self.last_position = 0
        
        logger.info(f"📊 Telemetry collector initialized (Zeek: {zeek_log_path})")
    
    def register_callback(self, callback: Callable):
        """Register callback for processed flows"""
        self.callbacks.append(callback)
        logger.info(f"📌 Registered callback: {callback.__name__}")
    
    def parse_zeek_json(self, log_line: str) -> Optional[Dict]:
        """Parse Zeek JSON log line"""
        try:
            # Skip comment lines
            if log_line.startswith('#'):
                return None
            
            data = json.loads(log_line)
            
            # Map Zeek fields to our format
            flow = {
                'timestamp': data.get('ts', ''),
                'src_ip': data.get('id.orig_h', ''),
                'src_port': data.get('id.orig_p', 0),
                'dst_ip': data.get('id.resp_h', ''),
                'dst_port': data.get('id.resp_p', 0),
                'protocol': data.get('proto', 'tcp').lower(),
                'duration': float(data.get('duration', 0)),
                'packets_fwd': int(data.get('orig_pkts', 0)),
                'packets_bwd': int(data.get('resp_pkts', 0)),
                'bytes_fwd': int(data.get('orig_ip_bytes', 0)),
                'bytes_bwd': int(data.get('resp_ip_bytes', 0)),
                'flags': data.get('conn_state', ''),
                'src_mac': data.get('src_mac', ''),
                'dst_mac': data.get('dst_mac', '')
            }
            
            return flow
        except json.JSONDecodeError:
            return None
        except Exception as e:
            logger.debug(f"Parse error: {e}")
            return None
    
    def read_zeek_logs(self, batch_size: int = 100):
        """Read new lines from Zeek log file"""
        try:
            path = Path(self.zeek_log_path)
            if not path.exists():
                logger.warning(f"Zeek log not found: {self.zeek_log_path}")
                return []
            
            with open(path, 'r') as f:
                # Seek to last position
                f.seek(self.last_position)
                
                flows = []
                for i, line in enumerate(f):
                    if i >= batch_size:
                        break
                    
                    parsed = self.parse_zeek_json(line.strip())
                    if parsed:
                        flows.append(parsed)
                
                # Update last position
                self.last_position = f.tell()
                
                return flows
        
        except Exception as e:
            logger.error(f"Error reading Zeek logs: {e}")
            return []
    
    def process_flow(self, raw_flow: Dict) -> Optional[Dict]:
        """Process raw flow into ML-ready features"""
        try:
            # Extract 8 features
            features = self.feature_extractor.extract_features(raw_flow)
            
            # Validate
            if not self.feature_extractor.validate_features(features):
                logger.debug(f"Invalid features: {features}")
                return None
            
            # Add context
            features['timestamp'] = raw_flow.get('timestamp', datetime.now().isoformat())
            
            return features
        
        except Exception as e:
            logger.error(f"Flow processing error: {e}")
            return None
    
    def collect_batch(self, batch_size: int = 100) -> List[Dict]:
        """Collect and process a batch of flows"""
        
        # Read from Zeek logs
        raw_flows = self.read_zeek_logs(batch_size)
        
        if not raw_flows:
            return []
        
        processed_flows = []
        for raw_flow in raw_flows:
            processed = self.process_flow(raw_flow)
            if processed:
                processed_flows.append(processed)
        
        logger.info(f"📥 Collected {len(processed_flows)} flows "
                   f"(rate: {len(processed_flows) * 3.6:.0f} flows/sec)")
        
        # Execute callbacks
        for callback in self.callbacks:
            try:
                for flow in processed_flows:
                    callback(flow)
            except Exception as e:
                logger.error(f"Callback error: {e}")
        
        return processed_flows
    
    def start_collection(self, interval_seconds: int = 5):
        """Start continuous collection in background"""
        if self.running:
            logger.warning("Collection already running")
            return
        
        self.running = True
        
        def collection_loop():
            logger.info(f"🔄 Telemetry collection started (interval: {interval_seconds}s)")
            
            import time
            while self.running:
                try:
                    self.collect_batch(batch_size=200)
                except Exception as e:
                    logger.error(f"Collection loop error: {e}")
                
                time.sleep(interval_seconds)
        
        thread = threading.Thread(target=collection_loop, daemon=True)
        thread.start()
        logger.info("✅ Collection thread started")
    
    def stop_collection(self):
        """Stop collection"""
        self.running = False
        logger.info("⏹️  Collection stopped")
    
    def get_statistics(self) -> Dict:
        """Get collection statistics"""
        return {
            "running": self.running,
            "log_path": self.zeek_log_path,
            "queue_size": self.flow_queue.qsize(),
            "last_position": self.last_position,
            "callbacks": len(self.callbacks)
        }


# Global instance
_telemetry = None

def get_telemetry_collector() -> TelemetryCollector:
    """Get or create global telemetry instance"""
    global _telemetry
    if _telemetry is None:
        _telemetry = TelemetryCollector()
    return _telemetry


if __name__ == '__main__':
    # Test feature extraction
    extractor = FeatureExtractor()
    
    test_flow = {
        'src_ip': '192.168.1.100',
        'dst_ip': '192.168.1.200',
        'src_port': 54321,
        'dst_port': 443,
        'protocol': 'tcp',
        'duration': 5.5,
        'packets_fwd': 50,
        'packets_bwd': 40,
        'bytes_fwd': 10000,
        'bytes_bwd': 20000,
        'flags': ['SYN', 'ACK', 'FIN']
    }
    
    features = extractor.extract_features(test_flow)
    print("🔍 Extracted Features:")
    for k, v in features.items():
        print(f"  {k}: {v}")
