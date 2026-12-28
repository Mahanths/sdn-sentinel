#!/usr/bin/env python3
"""
SDN Sentinel — Export Manager (Phase 11)
Provides CSV and JSON export functionality for devices, alerts,
audit logs, trust scores, and flow statistics.
"""

import csv
import json
import io
import logging
from datetime import datetime
from typing import List, Dict, Optional

logger = logging.getLogger(__name__)


class ExportManager:
    """
    Handles data export in CSV and JSON formats.
    Used by API endpoints and admin tooling.
    """

    @staticmethod
    def devices_to_csv(devices: List[Dict]) -> str:
        """
        Export device inventory to CSV format.

        Args:
            devices: List of device dicts from SOCStore or /hosts endpoint.

        Returns:
            CSV-formatted string.
        """
        if not devices:
            return ""

        output = io.StringIO()
        fieldnames = [
            "device_id", "mac", "vendor", "hostname", "primary_ip",
            "trust_score", "trust_state", "enforcement_state",
            "lifecycle_state", "os", "device_type",
            "flow_count", "packet_count", "byte_count",
            "first_seen", "last_seen"
        ]

        writer = csv.DictWriter(output, fieldnames=fieldnames, extrasaction="ignore")
        writer.writeheader()

        for dev in devices:
            row = {k: dev.get(k, "") for k in fieldnames}
            # Flatten IP list if needed
            ips = dev.get("associated_ips", dev.get("primary_ip", ""))
            if isinstance(ips, list):
                row["primary_ip"] = ips[0] if ips else ""
            writer.writerow(row)

        return output.getvalue()

    @staticmethod
    def alerts_to_csv(alerts: List[Dict]) -> str:
        """Export alerts to CSV format."""
        if not alerts:
            return ""

        output = io.StringIO()
        fieldnames = [
            "id", "timestamp", "device_id", "attack_type",
            "severity", "anomaly_score", "action"
        ]

        writer = csv.DictWriter(output, fieldnames=fieldnames, extrasaction="ignore")
        writer.writeheader()

        for alert in alerts:
            writer.writerow({k: alert.get(k, "") for k in fieldnames})

        return output.getvalue()

    @staticmethod
    def trust_history_to_csv(history: List[Dict]) -> str:
        """Export trust score history to CSV format."""
        if not history:
            return ""

        output = io.StringIO()
        fieldnames = [
            "id", "timestamp", "device_id", "trust_score",
            "previous_score", "trust_tier", "trigger",
            "anomaly_score", "malicious_prob", "attack_type"
        ]

        writer = csv.DictWriter(output, fieldnames=fieldnames, extrasaction="ignore")
        writer.writeheader()

        for entry in history:
            writer.writerow({k: entry.get(k, "") for k in fieldnames})

        return output.getvalue()

    @staticmethod
    def audit_logs_to_json(logs: List[Dict], pretty: bool = True) -> str:
        """Export audit logs to JSON format."""
        indent = 2 if pretty else None
        return json.dumps(logs, indent=indent, default=str)

    @staticmethod
    def flow_stats_to_csv(stats: List[Dict]) -> str:
        """Export flow statistics to CSV format."""
        if not stats:
            return ""

        output = io.StringIO()
        fieldnames = [
            "id", "timestamp", "device_id", "src_ip", "dst_ip",
            "src_port", "dst_port", "protocol",
            "packet_count", "byte_count", "flow_duration",
            "throughput_bps", "priority"
        ]

        writer = csv.DictWriter(output, fieldnames=fieldnames, extrasaction="ignore")
        writer.writeheader()

        for stat in stats:
            writer.writerow({k: stat.get(k, "") for k in fieldnames})

        return output.getvalue()

    @staticmethod
    def policies_to_json(policies: List[Dict], pretty: bool = True) -> str:
        """Export active policy rules to JSON format."""
        indent = 2 if pretty else None
        return json.dumps(policies, indent=indent, default=str)
