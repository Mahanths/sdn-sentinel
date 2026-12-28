#!/usr/bin/env python3
"""
SDN Sentinel — Standardized Metric Collector & Percentiles (Phase 3 / Task 3.2)
Tracks request accounting, latency samples, and computes statistical percentiles
(Average, Median, 95th Percentile, Maximum) across all control plane subsystems.
"""

import time
import math
import logging
import threading
from typing import Dict, List, Any

logger = logging.getLogger(__name__)

class MetricCollector:
    """
    Thread-safe metric collector and statistical accounting engine.
    """
    def __init__(self):
        self._lock = threading.Lock()
        self.request_counts: Dict[str, int] = {
            "rest_success": 0,
            "rest_failure": 0,
            "ovs_queries": 0,
            "enforcement_actions": 0
        }
        self.latency_samples: Dict[str, List[float]] = {
            "rest_latency_ms": [],
            "db_query_ms": [],
            "enforcement_ms": []
        }

    def record_request(self, category: str, count: int = 1):
        with self._lock:
            self.request_counts[category] = self.request_counts.get(category, 0) + count

    def record_latency(self, metric_name: str, duration_ms: float):
        with self._lock:
            if metric_name not in self.latency_samples:
                self.latency_samples[metric_name] = []
            self.latency_samples[metric_name].append(duration_ms)
            # Keep rolling window of last 1000 samples
            if len(self.latency_samples[metric_name]) > 1000:
                self.latency_samples[metric_name] = self.latency_samples[metric_name][-1000:]

    def get_percentiles(self, metric_name: str) -> Dict[str, float]:
        with self._lock:
            samples = self.latency_samples.get(metric_name, [])
            if not samples:
                return {"avg": 0.0, "median": 0.0, "p95": 0.0, "max": 0.0, "count": 0}
                
            sorted_s = sorted(samples)
            n = len(sorted_s)
            avg_val = sum(sorted_s) / n
            med_val = sorted_s[n // 2] if n % 2 != 0 else (sorted_s[n // 2 - 1] + sorted_s[n // 2]) / 2.0
            
            p95_idx = int(math.ceil(0.95 * n)) - 1
            p95_val = sorted_s[max(0, min(p95_idx, n - 1))]
            max_val = sorted_s[-1]
            
            return {
                "avg": round(avg_val, 2),
                "median": round(med_val, 2),
                "p95": round(p95_val, 2),
                "max": round(max_val, 2),
                "count": n
            }

    def get_all_metrics(self) -> Dict[str, Any]:
        with self._lock:
            res = {"counts": dict(self.request_counts), "latencies": {}}
        for m in self.latency_samples.keys():
            res["latencies"][m] = self.get_percentiles(m)
        return res

# Global singleton instance
metric_collector = MetricCollector()

class HostMetricsRegistry:
    """
    Authoritative Metrics Registry for Host Network Counters (Gate I compliance).
    Maintains packet, byte, and flow counts independently of the Host Repository.
    """
    def __init__(self):
        self._lock = threading.Lock()
        # mac -> {"packet_count": 0, "byte_count": 0.0, "flow_count": 0, "last_updated": 0.0}
        self.host_metrics: Dict[str, Dict[str, Any]] = {}

    def update_metrics(self, mac: str, packets: int = 0, bytes_: float = 0.0, flows: int = 0):
        with self._lock:
            if mac not in self.host_metrics:
                self.host_metrics[mac] = {"packet_count": 0, "byte_count": 0.0, "flow_count": 0, "last_updated": time.time()}
            m = self.host_metrics[mac]
            m["packet_count"] += packets
            m["byte_count"] += bytes_
            m["flow_count"] += flows
            m["last_updated"] = time.time()

    def get_metrics(self, mac: str) -> Dict[str, Any]:
        with self._lock:
            return self.host_metrics.get(mac, {"packet_count": 0, "byte_count": 0.0, "flow_count": 0})
            
    def get_all_metrics(self) -> Dict[str, Dict[str, Any]]:
        with self._lock:
            return {k: v.copy() for k, v in self.host_metrics.items()}
            
    def clear(self):
        with self._lock:
            self.host_metrics.clear()

host_metrics_registry = HostMetricsRegistry()
