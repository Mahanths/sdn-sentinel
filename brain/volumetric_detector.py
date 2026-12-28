import os
import json
import logging
from collections import deque
from typing import Dict, Any, List

logger = logging.getLogger(__name__)

class VolumetricThresholds:
    # PLACEHOLDER_ONLY thresholds - Not for production security!
    PLACEHOLDER_ONLY_FIXED_SYN_PPS = 50
    PLACEHOLDER_ONLY_RANDOM_SYN_PPS = 50
    PLACEHOLDER_ONLY_RANDOM_SYN_MIN_SOURCES = 1000
    
    PLACEHOLDER_ONLY_UDP_PPS = 50
    PLACEHOLDER_ONLY_UDP_BPS = 1000
    
    PLACEHOLDER_ONLY_PORT_SCAN_PORTS = 100
    
    PLACEHOLDER_ONLY_PERSISTENCE_WINDOWS = 2


class VolumetricDetector:
    def __init__(self):
        self.history: Dict[str, deque] = {}
        self.max_retention_seconds = 60
        self.results_dir = "/home/mahanth-s/sdnproject/phase3/results"
        self.log_file = os.path.join(self.results_dir, "volumetric_observations.jsonl")
        os.makedirs(self.results_dir, exist_ok=True)

    def ingest(self, payload: Dict[str, Any], record_to_file: bool = True):
        window_ms = payload.get("window_ms", 1000)
        victims = payload.get("victims", [])
        telemetry = payload.get("telemetry", {})

        # 1. OBSERVATION & 2. VALIDATION
        drops = telemetry.get("volumetric_packet_drops", 0) + telemetry.get("aggregation_keys_dropped", 0)
        observation_quality = "DEGRADED" if drops > 0 else "NORMAL"
        
        # Calculate coverage if we can
        total_processed = sum(v.get("packets_per_sec", 0) for v in victims)
        # Note: telemetry drops is cumulative, so for proper coverage we need drops_delta.
        # But this is just a single payload without history of telemetry. We'll leave it as drops>0 for degraded.

        record = {
            "timestamp_ms": payload.get("timestamp_ms"),
            "window_ms": window_ms,
            "source": payload.get("source"),
            "telemetry": telemetry,
            "victims": victims,
            "observation_status": f"OBSERVATION_{observation_quality}",
            "security_action": "OBSERVATION_ONLY"
        }

        if record_to_file:
            try:
                with open(self.log_file, "a") as f:
                    f.write(json.dumps(record) + "\n")
            except Exception as e:
                logger.error(f"Failed to persist observation: {e}")

        for v in victims:
            dst_ip = v.get("dst_ip")
            if not dst_ip:
                continue

            if dst_ip not in self.history:
                self.history[dst_ip] = deque(maxlen=self.max_retention_seconds)

            # 3. FEATURE EXTRACTION
            syn_pps = v.get("syn_per_sec", 0)
            pps = v.get("packets_per_sec", 0)
            bps = v.get("bytes_per_sec", 0)
            unique_src = v.get("unique_src_ips", 0)
            unique_src_capped = v.get("unique_src_ips_capped", False)
            unique_dst_ports = v.get("unique_dst_ports", 0)
            unique_dst_ports_capped = v.get("unique_dst_ports_capped", False)
            
            tcp_pps = v.get("tcp_packets_per_sec", 0)
            udp_pps = v.get("udp_packets_per_sec", 0)
            udp_bps = v.get("udp_bytes_per_sec", 0)

            v_features = {
                "syn_pps": syn_pps,
                "pps": pps,
                "bps": bps,
                "unique_src": unique_src,
                "unique_src_capped": unique_src_capped,
                "unique_dst_ports": unique_dst_ports,
                "unique_dst_ports_capped": unique_dst_ports_capped,
                "tcp_pps": tcp_pps,
                "udp_pps": udp_pps,
                "udp_bps": udp_bps,
                "timestamp_ms": payload.get("timestamp_ms"),
                "observation_quality": observation_quality
            }
            self.history[dst_ip].append(v_features)

            # 4. RULE EVALUATION
            classification = "NORMAL"
            evidence = {}
            
            if unique_dst_ports_capped and unique_dst_ports >= VolumetricThresholds.PLACEHOLDER_ONLY_PORT_SCAN_PORTS:
                classification = "PORT_SCAN"
                evidence = {"unique_dst_ports": unique_dst_ports, "capped": True}
            elif udp_pps >= VolumetricThresholds.PLACEHOLDER_ONLY_UDP_PPS and udp_bps >= VolumetricThresholds.PLACEHOLDER_ONLY_UDP_BPS:
                classification = "UDP_FLOOD"
                evidence = {"udp_pps": udp_pps, "udp_bps": udp_bps}
            elif syn_pps >= VolumetricThresholds.PLACEHOLDER_ONLY_RANDOM_SYN_PPS and unique_src_capped and unique_src >= VolumetricThresholds.PLACEHOLDER_ONLY_RANDOM_SYN_MIN_SOURCES:
                classification = "SYN_FLOOD_RANDOM_SOURCE"
                evidence = {"syn_pps": syn_pps, "unique_src": unique_src, "capped": True}
            elif syn_pps >= VolumetricThresholds.PLACEHOLDER_ONLY_FIXED_SYN_PPS and unique_src == 1:
                classification = "SYN_FLOOD_FIXED_SOURCE"
                evidence = {"syn_pps": syn_pps, "unique_src": unique_src}

            # 5. PERSISTENCE EVALUATION
            # We want to see if this specific classification has been true for N consecutive windows
            if classification != "NORMAL":
                hist = list(self.history[dst_ip])
                if len(hist) >= VolumetricThresholds.PLACEHOLDER_ONLY_PERSISTENCE_WINDOWS:
                    # Evaluate previous N windows with the exact same rules
                    consecutive = 0
                    # Walk backwards
                    for w in reversed(hist):
                        w_class = "NORMAL"
                        if w["unique_dst_ports_capped"] and w["unique_dst_ports"] >= VolumetricThresholds.PLACEHOLDER_ONLY_PORT_SCAN_PORTS:
                            w_class = "PORT_SCAN"
                        elif w["udp_pps"] >= VolumetricThresholds.PLACEHOLDER_ONLY_UDP_PPS and w["udp_bps"] >= VolumetricThresholds.PLACEHOLDER_ONLY_UDP_BPS:
                            w_class = "UDP_FLOOD"
                        elif w["syn_pps"] >= VolumetricThresholds.PLACEHOLDER_ONLY_RANDOM_SYN_PPS and w["unique_src_capped"] and w["unique_src"] >= VolumetricThresholds.PLACEHOLDER_ONLY_RANDOM_SYN_MIN_SOURCES:
                            w_class = "SYN_FLOOD_RANDOM_SOURCE"
                        elif w["syn_pps"] >= VolumetricThresholds.PLACEHOLDER_ONLY_FIXED_SYN_PPS and w["unique_src"] == 1:
                            w_class = "SYN_FLOOD_FIXED_SOURCE"
                            
                        if w_class == classification:
                            consecutive += 1
                        else:
                            break
                            
                    # 6. CLASSIFICATION & 7. DETECTION EVENT
                    if consecutive >= VolumetricThresholds.PLACEHOLDER_ONLY_PERSISTENCE_WINDOWS:
                        detection_event = {
                            "classification": classification,
                            "severity": "HIGH",
                            "dst_ip": dst_ip,
                            "timestamp": payload.get("timestamp_ms"),
                            "evidence": evidence,
                            "persistence_windows": consecutive,
                            "observation_quality": observation_quality,
                            "coverage": "UNKNOWN_DUE_TO_DROPS" if observation_quality == "DEGRADED" else "100%",
                            "source": "volumetric_detector",
                            "enforcement": "NONE"
                        }
                        logger.info(f"[VOLUMETRIC CLASSIFICATION] {json.dumps(detection_event)}")

detector_instance = VolumetricDetector()
