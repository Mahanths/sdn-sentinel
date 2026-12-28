#!/usr/bin/env python3
"""Real L2-L7 Deep Packet Inspection (DPI) engine for SDN Sentinel A1.3.

Design guarantees:
- Genuine packet header & application-layer metadata decoding via ``dpkt``.
- Strictly distinguishes plaintext metadata inspection (DNS, DHCP, HTTP, ARP, ICMP)
  from encrypted session metadata (TLS ClientHello SNI/ALPN/version/JA3).
  Never claims decrypted payload inspection for encrypted traffic.
- Zero unnecessary sensitive payload retention: never stores raw packet bytes,
  HTTP bodies, cookies, Authorization header values, or query-string values.
- Bounded queues, bounded session table, bounded SQLite retention, explicit drop,
  malformed-packet, parse-error, and latency counters.
"""

from __future__ import annotations

import collections
import dataclasses
import hashlib
import json
import logging
import math
import os
import queue
import re
import socket
import sqlite3
import struct
import threading
import time
from typing import Any, Dict, Iterable, List, Optional, Tuple
from urllib.parse import quote, urlsplit

import dpkt

logger = logging.getLogger("dpi_engine")

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

MAX_QUEUE_DEFAULT = 4096
MAX_SESSIONS_DEFAULT = 2048
SESSION_TTL_DEFAULT_S = 300.0
PRUNE_EVERY_FLUSHES_DEFAULT = 20
MAX_DB_EVENTS_DEFAULT = 20000
MAX_DB_SESSIONS_DEFAULT = 5000
MAX_ARP_MAPPINGS = 1024

HTTP_METHODS = (
    b"GET ",
    b"POST ",
    b"PUT ",
    b"DELETE ",
    b"HEAD ",
    b"OPTIONS ",
    b"PATCH ",
    b"CONNECT ",
    b"TRACE ",
)

SUSPICIOUS_UA_RE = re.compile(
    r"(sqlmap|nikto|nmap|masscan|dirbuster|gobuster|ffuf|hydra|wpscan|acunetix|nessus|zgrab|burp)",
    re.IGNORECASE,
)

SUSPICIOUS_URI_RE = re.compile(
    r"(\.\./|\.\.%2f|union\s+select|select\s+.*\s+from|<script|%3cscript|/etc/passwd|cmd\.exe|\|\s*sh\b)",
    re.IGNORECASE,
)

GREASE_VALUES = {
    0x0A0A, 0x1A1A, 0x2A2A, 0x3A3A, 0x4A4A, 0x5A5A, 0x6A6A, 0x7A7A,
    0x8A8A, 0x9A9A, 0xAAAA, 0xBABA, 0xCACA, 0xDADA, 0xEAEA, 0xFAFA,
}

TLS_VERSION_NAMES = {
    0x0300: "SSL 3.0",
    0x0301: "TLS 1.0",
    0x0302: "TLS 1.1",
    0x0303: "TLS 1.2",
    0x0304: "TLS 1.3",
}

DNS_QTYPE_NAMES = {
    1: "A",
    2: "NS",
    5: "CNAME",
    6: "SOA",
    10: "NULL",
    12: "PTR",
    15: "MX",
    16: "TXT",
    28: "AAAA",
    33: "SRV",
    255: "ANY",
}

DHCP_MSG_TYPES = {
    1: "DISCOVER",
    2: "OFFER",
    3: "REQUEST",
    4: "DECLINE",
    5: "ACK",
    6: "NAK",
    7: "RELEASE",
    8: "INFORM",
}

WELL_KNOWN_TCP_PORTS = {
    20: "FTP-DATA",
    21: "FTP",
    22: "SSH",
    23: "TELNET",
    25: "SMTP",
    53: "DNS",
    80: "HTTP",
    110: "POP3",
    143: "IMAP",
    443: "TLS",
    445: "SMB",
    465: "SMTPS",
    587: "SMTP-SUBMISSION",
    993: "IMAPS",
    995: "POP3S",
    1883: "MQTT",
    3306: "MYSQL",
    3389: "RDP",
    5432: "POSTGRES",
    8080: "HTTP",
    8443: "TLS",
    8883: "MQTTS",
}

WELL_KNOWN_UDP_PORTS = {
    53: "DNS",
    67: "DHCP",
    68: "DHCP",
    123: "NTP",
    161: "SNMP",
    162: "SNMP-TRAP",
    443: "QUIC",
    1900: "SSDP",
    5353: "MDNS",
    5355: "LLMNR",
}

STANDARD_HTTP_PORTS = {80, 8000, 8080, 8081, 8888}
STANDARD_TLS_PORTS = {443, 465, 636, 853, 993, 995, 5061, 8443, 8883}
STANDARD_DNS_PORTS = {53, 5353, 5355}


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _mac_str(raw: bytes) -> str:
    if not raw or len(raw) != 6:
        return ""
    return ":".join(f"{b:02X}" for b in raw)


def _ip_str(raw: bytes) -> str:
    try:
        if len(raw) == 4:
            return socket.inet_ntop(socket.AF_INET, raw)
        if len(raw) == 16:
            return socket.inet_ntop(socket.AF_INET6, raw)
    except Exception:
        pass
    return ""


def _shannon_entropy(value: str) -> float:
    if not value:
        return 0.0
    counts = collections.Counter(value)
    length = float(len(value))
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def _tcp_flags_str(flags: int) -> str:
    names = []
    if flags & dpkt.tcp.TH_FIN:
        names.append("FIN")
    if flags & dpkt.tcp.TH_SYN:
        names.append("SYN")
    if flags & dpkt.tcp.TH_RST:
        names.append("RST")
    if flags & dpkt.tcp.TH_PUSH:
        names.append("PSH")
    if flags & dpkt.tcp.TH_ACK:
        names.append("ACK")
    if flags & dpkt.tcp.TH_URG:
        names.append("URG")
    if flags & dpkt.tcp.TH_ECE:
        names.append("ECE")
    if flags & dpkt.tcp.TH_CWR:
        names.append("CWR")
    return ",".join(names) if names else "NONE"


def _canonical_session_key(
    src_ip: str, src_port: int, dst_ip: str, dst_port: int, l4_proto: str
) -> Tuple[str, str]:
    ep_a = (src_ip or "", int(src_port or 0))
    ep_b = (dst_ip or "", int(dst_port or 0))
    if ep_a <= ep_b:
        raw_key = f"{l4_proto}|{ep_a[0]}:{ep_a[1]}<->{ep_b[0]}:{ep_b[1]}"
    else:
        raw_key = f"{l4_proto}|{ep_b[0]}:{ep_b[1]}<->{ep_a[0]}:{ep_a[1]}"
    session_id = "dpi-" + hashlib.sha1(raw_key.encode("utf-8")).hexdigest()[:16]
    return raw_key, session_id


def _sanitize_uri_path(raw_uri: str) -> Tuple[str, bool]:
    """Strip query strings/fragments to prevent persisting sensitive tokens or PII."""
    try:
        parts = urlsplit(raw_uri)
        path = (parts.path or "/")[:256]
        has_query = bool(parts.query)
        return path, has_query
    except Exception:
        cleaned = raw_uri.split("?", 1)[0].split("#", 1)[0][:256]
        return cleaned, ("?" in raw_uri)


def _decode_dns_name(buf: bytes, offset: int) -> str:
    try:
        name, _ = dpkt.dns.DNS.unpack_name(buf, offset)
        return name[:253]
    except Exception:
        return ""


def _parse_tls_client_hello(payload: bytes) -> Optional[Dict[str, Any]]:
    """Parse TLS Record + ClientHello handshake metadata without decrypting payloads."""
    if len(payload) < 43:
        return None
    # ContentType 0x16 (Handshake), TLS major 0x03, minor 0x00..0x04
    if payload[0] != 0x16 or payload[1] != 0x03 or payload[2] > 0x04:
        return None
    rec_len = struct.unpack("!H", payload[3:5])[0]
    if rec_len <= 0 or len(payload) < 5 + min(rec_len, 4):
        return None
    hs = payload[5:5 + rec_len]
    if len(hs) < 38 or hs[0] != 0x01:  # HandshakeType ClientHello = 1
        return None
    hs_len = (hs[1] << 16) | (hs[2] << 8) | hs[3]
    if hs_len <= 0 or len(hs) < 4 + min(hs_len, 34):
        return None

    pos = 4
    client_ver = struct.unpack("!H", hs[pos:pos + 2])[0]
    pos += 2
    pos += 32  # Random
    if pos >= len(hs):
        return None
    sid_len = hs[pos]
    pos += 1 + sid_len
    if pos + 2 > len(hs):
        return None

    cs_len = struct.unpack("!H", hs[pos:pos + 2])[0]
    pos += 2
    if pos + cs_len > len(hs) or cs_len % 2 != 0:
        return None
    ciphers: List[int] = []
    for i in range(0, cs_len, 2):
        cs = struct.unpack("!H", hs[pos + i:pos + i + 2])[0]
        if cs not in GREASE_VALUES:
            ciphers.append(cs)
    pos += cs_len

    if pos >= len(hs):
        return None
    comp_len = hs[pos]
    pos += 1 + comp_len

    sni: Optional[str] = None
    alpn: List[str] = []
    extensions: List[int] = []
    curves: List[int] = []
    point_formats: List[int] = []
    negotiated_ver = client_ver

    if pos + 2 <= len(hs):
        ext_total = struct.unpack("!H", hs[pos:pos + 2])[0]
        pos += 2
        ext_end = min(len(hs), pos + ext_total)
        while pos + 4 <= ext_end:
            ext_type, ext_len = struct.unpack("!HH", hs[pos:pos + 4])
            pos += 4
            if pos + ext_len > ext_end:
                break
            ext_data = hs[pos:pos + ext_len]
            pos += ext_len
            if ext_type not in GREASE_VALUES:
                extensions.append(ext_type)

            if ext_type == 0x0000 and len(ext_data) >= 5:  # SNI
                list_len = struct.unpack("!H", ext_data[0:2])[0]
                ep = 2
                while ep + 3 <= min(len(ext_data), 2 + list_len):
                    name_type = ext_data[ep]
                    name_len = struct.unpack("!H", ext_data[ep + 1:ep + 3])[0]
                    ep += 3
                    if ep + name_len <= len(ext_data) and name_type == 0:
                        try:
                            sni = ext_data[ep:ep + name_len].decode("ascii", errors="ignore")[:253]
                        except Exception:
                            pass
                        break
                    ep += name_len
            elif ext_type == 0x0010 and len(ext_data) >= 3:  # ALPN
                list_len = struct.unpack("!H", ext_data[0:2])[0]
                ep = 2
                while ep < min(len(ext_data), 2 + list_len):
                    plen = ext_data[ep]
                    ep += 1
                    if ep + plen <= len(ext_data):
                        proto_name = ext_data[ep:ep + plen].decode("ascii", errors="ignore")
                        if proto_name:
                            alpn.append(proto_name[:32])
                    ep += plen
            elif ext_type == 0x000A and len(ext_data) >= 2:  # supported_groups
                g_len = struct.unpack("!H", ext_data[0:2])[0]
                for gi in range(2, min(len(ext_data), 2 + g_len) - 1, 2):
                    gval = struct.unpack("!H", ext_data[gi:gi + 2])[0]
                    if gval not in GREASE_VALUES:
                        curves.append(gval)
            elif ext_type == 0x000B and len(ext_data) >= 1:  # ec_point_formats
                pf_len = ext_data[0]
                for pi in range(1, min(len(ext_data), 1 + pf_len)):
                    point_formats.append(ext_data[pi])
            elif ext_type == 0x002B and len(ext_data) >= 3:  # supported_versions
                sv_len = ext_data[0]
                vers = []
                for vi in range(1, min(len(ext_data), 1 + sv_len) - 1, 2):
                    vval = struct.unpack("!H", ext_data[vi:vi + 2])[0]
                    if vval not in GREASE_VALUES:
                        vers.append(vval)
                if 0x0304 in vers:
                    negotiated_ver = 0x0304
                elif vers:
                    negotiated_ver = max(vers)

    ja3_str = ",".join([
        str(client_ver),
        "-".join(str(c) for c in ciphers),
        "-".join(str(e) for e in extensions),
        "-".join(str(g) for g in curves),
        "-".join(str(p) for p in point_formats),
    ])
    ja3_hash = hashlib.md5(ja3_str.encode("ascii")).hexdigest()

    return {
        "tls_record_version": TLS_VERSION_NAMES.get(negotiated_ver, f"0x{negotiated_ver:04x}"),
        "tls_handshake": "ClientHello",
        "sni": sni,
        "alpn": alpn[:6],
        "cipher_count": len(ciphers),
        "ja3": ja3_hash,
        "encrypted_payload": True,
        "payload_inspected": False,
    }


def _parse_http_metadata(payload: bytes) -> Optional[Dict[str, Any]]:
    """Parse HTTP/1.x request or response headers without storing bodies, cookies, or auth values."""
    if not payload or len(payload) < 8:
        return None
    is_req = any(payload.startswith(m) for m in HTTP_METHODS)
    is_resp = payload.startswith(b"HTTP/1.")
    if not (is_req or is_resp):
        return None

    head_end = payload.find(b"\r\n\r\n")
    head_bytes = payload[:head_end] if head_end != -1 else payload[:2048]
    try:
        head_text = head_bytes.decode("latin-1", errors="replace")
    except Exception:
        return None
    lines = head_text.split("\r\n")
    if not lines:
        return None

    first = lines[0].strip()
    meta: Dict[str, Any] = {
        "encrypted_payload": False,
        "payload_inspected": True,
        "has_cleartext_auth": False,
        "has_cookie_header": False,
    }

    if is_req:
        parts = first.split(" ", 2)
        if len(parts) < 2:
            return None
        raw_uri = parts[1]
        sanitized_path, has_query = _sanitize_uri_path(raw_uri)
        meta["direction"] = "REQUEST"
        meta["method"] = parts[0][:16]
        meta["uri_path"] = sanitized_path
        meta["has_query"] = has_query
        meta["http_version"] = parts[2][:16] if len(parts) > 2 else "HTTP/1.0"
        meta["_raw_uri_check"] = raw_uri[:512]
    else:
        parts = first.split(" ", 2)
        if len(parts) < 2:
            return None
        meta["direction"] = "RESPONSE"
        meta["http_version"] = parts[0][:16]
        try:
            meta["status_code"] = int(parts[1])
        except ValueError:
            meta["status_code"] = 0

    for line in lines[1:40]:
        if ":" not in line:
            continue
        hk, hv = line.split(":", 1)
        hk_low = hk.strip().lower()
        hv_clean = hv.strip()
        if hk_low == "host":
            meta["host"] = hv_clean[:128]
        elif hk_low == "user-agent":
            meta["user_agent"] = hv_clean[:160]
        elif hk_low == "content-type":
            meta["content_type"] = hv_clean[:80]
        elif hk_low == "server":
            meta["server"] = hv_clean[:80]
        elif hk_low in ("authorization", "proxy-authorization"):
            # Security invariant: NEVER persist header value!
            meta["has_cleartext_auth"] = True
        elif hk_low in ("cookie", "set-cookie"):
            # Security invariant: NEVER persist cookie value!
            meta["has_cookie_header"] = True
    return meta


def _parse_dns_metadata(payload: bytes) -> Optional[Dict[str, Any]]:
    if not payload or len(payload) < 12:
        return None
    try:
        dns = dpkt.dns.DNS(payload)
    except Exception:
        return None
    if len(dns.qd) > 16 or len(dns.an) > 32:
        return None
    if dns.opcode not in (0, 1, 2, 4, 5):
        return None
    if not dns.qd and not dns.an:
        return None

    queries = []
    for q in dns.qd[:8]:
        qname = (getattr(q, "name", "") or "")[:253]
        qtype = getattr(q, "type", 0)
        if qname:
            queries.append({
                "name": qname,
                "type": DNS_QTYPE_NAMES.get(qtype, str(qtype)),
            })

    answers = []
    for ans in dns.an[:10]:
        aname = (getattr(ans, "name", "") or "")[:253]
        atype = getattr(ans, "type", 0)
        val = ""
        if atype == 1 and getattr(ans, "ip", None):
            val = _ip_str(ans.ip)
        elif atype == 28 and getattr(ans, "ip6", None):
            val = _ip_str(ans.ip6)
        elif atype == 5 and getattr(ans, "cname", None):
            val = str(ans.cname)[:128]
        elif atype == 16:
            val = f"TXT({len(getattr(ans, 'text', []) or [])})"
        answers.append({
            "name": aname,
            "type": DNS_QTYPE_NAMES.get(atype, str(atype)),
            "value": val,
        })

    return {
        "qr": "RESPONSE" if dns.qr else "QUERY",
        "tx_id": int(dns.id),
        "rcode": int(dns.rcode),
        "queries": queries,
        "answers": answers,
        "encrypted_payload": False,
        "payload_inspected": True,
    }


def _parse_dhcp_metadata(payload: bytes) -> Optional[Dict[str, Any]]:
    if not payload or len(payload) < 240:
        return None
    # Magic cookie 99.130.83.99 at offset 236
    if payload[236:240] != b"\x63\x82\x53\x63":
        return None
    try:
        dhcp = dpkt.dhcp.DHCP(payload)
    except Exception:
        return None

    chaddr = _mac_str(bytes(dhcp.chaddr)[:6])
    yiaddr = _ip_str(struct.pack("!I", dhcp.yiaddr)) if dhcp.yiaddr else ""
    ciaddr = _ip_str(struct.pack("!I", dhcp.ciaddr)) if dhcp.ciaddr else ""
    msg_type = None
    hostname = None
    requested_ip = None

    for opt_code, opt_val in (dhcp.opts or []):
        if opt_code == 53 and opt_val:
            msg_type = DHCP_MSG_TYPES.get(opt_val[0], str(opt_val[0]))
        elif opt_code == 12 and opt_val:
            hostname = opt_val.decode("utf-8", errors="ignore")[:64]
        elif opt_code == 50 and len(opt_val) == 4:
            requested_ip = _ip_str(opt_val)

    return {
        "msg_type": msg_type or ("REQUEST" if dhcp.op == 1 else "REPLY"),
        "client_mac": chaddr,
        "ciaddr": ciaddr,
        "yiaddr": yiaddr,
        "requested_ip": requested_ip,
        "hostname": hostname,
        "encrypted_payload": False,
        "payload_inspected": True,
    }


# ---------------------------------------------------------------------------
# Engine & Session Reconstruction
# ---------------------------------------------------------------------------

class DpiEngine:
    """Thread-safe L2-L7 DPI decoder, threat analyzer, and bounded session tracker."""

    def __init__(self, max_sessions: int = MAX_SESSIONS_DEFAULT, session_ttl_s: float = SESSION_TTL_DEFAULT_S):
        self.max_sessions = max(16, int(max_sessions))
        self.session_ttl_s = max(1.0, float(session_ttl_s))
        self._lock = threading.Lock()
        self.sessions: "collections.OrderedDict[str, Dict[str, Any]]" = collections.OrderedDict()
        self._arp_ip_to_mac: "collections.OrderedDict[str, str]" = collections.OrderedDict()

        # Counters
        self.packets_received = 0
        self.packets_processed = 0
        self.packets_dropped = 0
        self.parse_errors = 0
        self.malformed_packets = 0
        self.events_emitted = 0
        self.threats_detected = 0
        self.encrypted_events = 0
        self.plaintext_events = 0
        self.expired_sessions = 0
        self._latency_total_us = 0.0
        self._latency_count = 0
        self._latency_max_us = 0.0
        self.protocol_counts: Dict[str, int] = collections.Counter()
        self.threat_counts: Dict[str, int] = collections.Counter()

    def expire_idle_sessions(self, now_ts: Optional[float] = None) -> int:
        """Evict sessions idle longer than ``session_ttl_s``."""
        now = float(now_ts if now_ts is not None else time.time())
        cutoff = now - self.session_ttl_s
        removed = 0
        with self._lock:
            stale_keys = [k for k, s in self.sessions.items() if s.get("last_seen", 0.0) < cutoff]
            for k in stale_keys:
                self.sessions.pop(k, None)
                removed += 1
            self.expired_sessions += removed
        return removed

    def record_drop(self, count: int = 1) -> None:
        with self._lock:
            self.packets_dropped += count

    def get_stats(self, queue_depth: int = 0, queue_capacity: int = MAX_QUEUE_DEFAULT) -> Dict[str, Any]:
        with self._lock:
            avg_lat = (self._latency_total_us / self._latency_count) if self._latency_count else 0.0
            return {
                "packets_received": self.packets_received,
                "packets_processed": self.packets_processed,
                "packets_dropped": self.packets_dropped,
                "parse_errors": self.parse_errors,
                "malformed_packets": self.malformed_packets,
                "events_emitted": self.events_emitted,
                "threats_detected": self.threats_detected,
                "encrypted_events": self.encrypted_events,
                "plaintext_events": self.plaintext_events,
                "encrypted_payload_inspected": False,
                "avg_parse_latency_us": round(avg_lat, 2),
                "max_parse_latency_us": round(self._latency_max_us, 2),
                "queue_depth": int(queue_depth),
                "queue_capacity": int(queue_capacity),
                "active_sessions": len(self.sessions),
                "max_sessions": self.max_sessions,
                "expired_sessions": self.expired_sessions,
                "session_ttl_s": self.session_ttl_s,
                "protocol_counts": dict(self.protocol_counts),
                "threat_counts": dict(self.threat_counts),
            }

    def get_sessions_snapshot(self, limit: int = 100, threat_only: bool = False) -> List[Dict[str, Any]]:
        with self._lock:
            items = list(self.sessions.values())
        items.sort(key=lambda s: s.get("last_seen", 0.0), reverse=True)
        if threat_only:
            items = [s for s in items if s.get("threats")]
        out = []
        for s in items[:max(1, min(limit, 500))]:
            out.append({
                **s,
                "protocols": sorted(s["protocols"]),
                "sni_list": sorted(s["sni_list"])[:10],
                "dns_names": sorted(s["dns_names"])[:10],
                "http_hosts": sorted(s["http_hosts"])[:10],
                "threats": sorted(s["threats"]),
            })
        return out

    def _update_arp_cache(self, sender_ip: str, sender_mac: str) -> Optional[Dict[str, str]]:
        if not sender_ip or sender_ip == "0.0.0.0" or not sender_mac:
            return None
        with self._lock:
            prev_mac = self._arp_ip_to_mac.get(sender_ip)
            if prev_mac and prev_mac != sender_mac:
                self._arp_ip_to_mac[sender_ip] = sender_mac
                self._arp_ip_to_mac.move_to_end(sender_ip)
                return {"previous_mac": prev_mac, "new_mac": sender_mac}
            self._arp_ip_to_mac[sender_ip] = sender_mac
            self._arp_ip_to_mac.move_to_end(sender_ip)
            while len(self._arp_ip_to_mac) > MAX_ARP_MAPPINGS:
                self._arp_ip_to_mac.popitem(last=False)
        return None

    def _update_session(self, event: Dict[str, Any]) -> Tuple[Optional[Dict[str, Any]], bool]:
        skey = event.get("session_key")
        if not skey:
            return None, False
        now_ts = event["timestamp"]
        with self._lock:
            sess = self.sessions.get(skey)
            if sess is None:
                sess = {
                    "session_id": event["session_id"],
                    "session_key": skey,
                    "src_ip": event["src_ip"],
                    "src_port": event["src_port"],
                    "dst_ip": event["dst_ip"],
                    "dst_port": event["dst_port"],
                    "l4_protocol": event["l4_protocol"],
                    "app_protocol": event["app_protocol"],
                    "protocols": set(),
                    "first_seen": now_ts,
                    "last_seen": now_ts,
                    "packet_count": 0,
                    "byte_count": 0,
                    "encrypted": bool(event.get("encrypted_payload")),
                    "sni_list": set(),
                    "dns_names": set(),
                    "http_hosts": set(),
                    "threats": set(),
                }
                self.sessions[skey] = sess
                while len(self.sessions) > self.max_sessions:
                    self.sessions.popitem(last=False)
            else:
                self.sessions.move_to_end(skey)

            sess["last_seen"] = max(sess["last_seen"], now_ts)
            sess["packet_count"] += 1
            sess["byte_count"] += int(event.get("packet_length") or 0)
            if event.get("app_protocol") and event["app_protocol"] != "UNKNOWN":
                ev_proto = event["app_protocol"]
                cur_proto = sess.get("app_protocol") or "UNKNOWN"
                # Never downgrade a confirmed L7 session protocol (TLS/HTTP/DNS/DHCP) back to bare TCP/UDP on an ACK.
                if ev_proto not in ("TCP", "UDP") or cur_proto in ("UNKNOWN", "TCP", "UDP"):
                    sess["app_protocol"] = ev_proto
                sess["protocols"].add(ev_proto)
            elif event.get("l4_protocol"):
                sess["protocols"].add(event["l4_protocol"])
            if event.get("encrypted_payload"):
                sess["encrypted"] = True

            meta = event.get("metadata") or {}
            if meta.get("sni"):
                sess["sni_list"].add(meta["sni"])
            if meta.get("host"):
                sess["http_hosts"].add(meta["host"])
            for q in meta.get("queries", []) or []:
                if isinstance(q, dict) and q.get("name"):
                    sess["dns_names"].add(q["name"])
            for t in event.get("threats", []) or []:
                if isinstance(t, dict) and t.get("code"):
                    sess["threats"].add(t["code"])

            snapshot = {
                "session_id": sess["session_id"],
                "session_key": sess["session_key"],
                "src_ip": sess["src_ip"],
                "src_port": sess["src_port"],
                "dst_ip": sess["dst_ip"],
                "dst_port": sess["dst_port"],
                "l4_protocol": sess["l4_protocol"],
                "app_protocol": sess["app_protocol"],
                "protocols": sorted(sess["protocols"]),
                "first_seen": sess["first_seen"],
                "last_seen": sess["last_seen"],
                "duration_ms": round(max(0.0, (sess["last_seen"] - sess["first_seen"]) * 1000.0), 2),
                "packet_count": sess["packet_count"],
                "byte_count": sess["byte_count"],
                "encrypted": sess["encrypted"],
                "sni_list": sorted(sess["sni_list"])[:10],
                "dns_names": sorted(sess["dns_names"])[:10],
                "http_hosts": sorted(sess["http_hosts"])[:10],
                "threats": sorted(sess["threats"]),
            }
            return snapshot, True

    def inspect_frame(self, raw_frame: bytes, timestamp: Optional[float] = None) -> Tuple[Optional[Dict[str, Any]], Optional[Dict[str, Any]]]:
        """Decode one Ethernet frame into a normalized DPI event and updated session snapshot."""
        t0 = time.perf_counter()
        ts = float(timestamp if timestamp is not None else time.time())
        with self._lock:
            self.packets_received += 1

        if not raw_frame or len(raw_frame) < 14:
            with self._lock:
                self.malformed_packets += 1
            return None, None

        try:
            eth = dpkt.ethernet.Ethernet(raw_frame)
        except Exception:
            with self._lock:
                self.malformed_packets += 1
                self.parse_errors += 1
            return None, None

        try:
            # Extract 802.1Q / QinQ VLAN tags cleanly across dpkt versions
            vlan_tags: List[int] = []
            raw_vtags = getattr(eth, "vlan_tags", None)
            if raw_vtags:
                for vt in raw_vtags:
                    vid = getattr(vt, "id", None)
                    if vid is not None:
                        vlan_tags.append(int(vid))
            elif getattr(eth, "tag", None) is not None:
                vlan_tags.append(int(eth.tag))
            primary_vlan = vlan_tags[0] if vlan_tags else None

            event: Dict[str, Any] = {
                "timestamp": ts,
                "packet_length": len(raw_frame),
                "src_mac": _mac_str(eth.src),
                "dst_mac": _mac_str(eth.dst),
                "vlan_id": primary_vlan,
                "eth_type": f"0x{eth.type:04x}",
                "src_ip": "",
                "dst_ip": "",
                "src_port": 0,
                "dst_port": 0,
                "l3_protocol": "OTHER",
                "l4_protocol": "NONE",
                "app_protocol": "UNKNOWN",
                "identification_method": "header",
                "encrypted_payload": False,
                "payload_inspected": False,
                "summary": "",
                "metadata": ({"vlan_tags": vlan_tags} if vlan_tags else {}),
                "threats": [],
                "severity": "INFO",
                "session_id": "",
                "session_key": "",
            }

            threats: List[Dict[str, str]] = []
            data = eth.data

            # --- ARP ---
            if isinstance(data, dpkt.arp.ARP):
                event["l3_protocol"] = "ARP"
                event["l4_protocol"] = "ARP"
                event["app_protocol"] = "ARP"
                event["payload_inspected"] = True
                sip = _ip_str(data.spa)
                tip = _ip_str(data.tpa)
                sha = _mac_str(data.sha)
                tha = _mac_str(data.tha)
                op_name = "REQUEST" if data.op == dpkt.arp.ARP_OP_REQUEST else (
                    "REPLY" if data.op == dpkt.arp.ARP_OP_REPLY else str(data.op)
                )
                is_grat = bool(sip and sip == tip)
                event["src_ip"] = sip
                event["dst_ip"] = tip
                event["metadata"] = {
                    "arp_op": op_name,
                    "sender_mac": sha,
                    "sender_ip": sip,
                    "target_mac": tha,
                    "target_ip": tip,
                    "is_gratuitous": is_grat,
                }
                event["summary"] = f"ARP {op_name} {sip} -> {tip}" + (" (gratuitous)" if is_grat else "")
                conflict = self._update_arp_cache(sip, sha)
                if conflict:
                    threats.append({
                        "code": "ARP_SPOOF_ANOMALY",
                        "severity": "HIGH",
                        "detail": f"IP {sip} changed MAC {conflict['previous_mac']} -> {conflict['new_mac']}",
                    })

            # --- IPv4 / IPv6 ---
            elif isinstance(data, (dpkt.ip.IP, dpkt.ip6.IP6)):
                is_v6 = isinstance(data, dpkt.ip6.IP6)
                event["l3_protocol"] = "IPv6" if is_v6 else "IPv4"
                event["src_ip"] = _ip_str(data.src)
                event["dst_ip"] = _ip_str(data.dst)
                event["metadata"]["ttl_or_hlim"] = int(data.hlim if is_v6 else data.ttl)

                l4 = data.data
                payload = b""

                if isinstance(l4, dpkt.tcp.TCP):
                    event["l4_protocol"] = "TCP"
                    event["src_port"] = int(l4.sport)
                    event["dst_port"] = int(l4.dport)
                    flags = int(l4.flags)
                    event["metadata"]["tcp_flags"] = _tcp_flags_str(flags)
                    event["metadata"]["tcp_window"] = int(l4.win)
                    payload = bytes(l4.data or b"")
                    event["metadata"]["payload_bytes"] = len(payload)

                    # Suspicious TCP flag scans
                    if flags == 0:
                        threats.append({"code": "TCP_NULL_SCAN", "severity": "MEDIUM", "detail": "TCP packet with no flags set"})
                    elif (flags & (dpkt.tcp.TH_FIN | dpkt.tcp.TH_PUSH | dpkt.tcp.TH_URG)) == (
                        dpkt.tcp.TH_FIN | dpkt.tcp.TH_PUSH | dpkt.tcp.TH_URG
                    ):
                        threats.append({"code": "TCP_XMAS_SCAN", "severity": "MEDIUM", "detail": "TCP XMAS flags (FIN+PSH+URG)"})
                    elif (flags & dpkt.tcp.TH_SYN) and (flags & dpkt.tcp.TH_FIN):
                        threats.append({"code": "TCP_SYN_FIN_SCAN", "severity": "MEDIUM", "detail": "TCP invalid SYN+FIN combination"})

                    # Signature-based L7 decoding
                    tls_meta = _parse_tls_client_hello(payload)
                    http_meta = None if tls_meta else _parse_http_metadata(payload)
                    if tls_meta:
                        event["app_protocol"] = "TLS"
                        event["identification_method"] = "signature"
                        event["encrypted_payload"] = True
                        event["payload_inspected"] = False
                        event["metadata"].update(tls_meta)
                        sni = tls_meta.get("sni") or "unknown"
                        event["summary"] = f"TLS {tls_meta['tls_record_version']} ClientHello SNI={sni} JA3={tls_meta['ja3'][:10]}"
                        if event["dst_port"] not in STANDARD_TLS_PORTS and event["src_port"] not in STANDARD_TLS_PORTS:
                            threats.append({
                                "code": "PROTOCOL_PORT_MISMATCH",
                                "severity": "LOW",
                                "detail": f"TLS ClientHello observed on non-standard port {event['dst_port']}",
                            })
                    elif http_meta:
                        raw_uri_check = http_meta.pop("_raw_uri_check", "")
                        event["app_protocol"] = "HTTP"
                        event["identification_method"] = "signature"
                        event["encrypted_payload"] = False
                        event["payload_inspected"] = True
                        event["metadata"].update(http_meta)
                        if http_meta.get("direction") == "REQUEST":
                            event["summary"] = f"HTTP {http_meta.get('method')} {http_meta.get('host', event['dst_ip'])}{http_meta.get('uri_path', '/')}"
                        else:
                            event["summary"] = f"HTTP {http_meta.get('http_version')} {http_meta.get('status_code')}"
                        if http_meta.get("has_cleartext_auth"):
                            threats.append({
                                "code": "HTTP_CLEARTEXT_AUTH",
                                "severity": "HIGH",
                                "detail": "Authorization header transmitted over unencrypted HTTP (value redacted)",
                            })
                        ua = http_meta.get("user_agent") or ""
                        if ua and SUSPICIOUS_UA_RE.search(ua):
                            threats.append({
                                "code": "HTTP_SUSPICIOUS_UA",
                                "severity": "MEDIUM",
                                "detail": f"Scanner/attack tool User-Agent pattern matched",
                            })
                        if raw_uri_check and SUSPICIOUS_URI_RE.search(raw_uri_check):
                            threats.append({
                                "code": "HTTP_SUSPICIOUS_URI",
                                "severity": "HIGH",
                                "detail": "Suspicious path traversal/injection pattern in HTTP request URI",
                            })
                        if http_meta.get("direction") == "REQUEST" and event["dst_port"] not in STANDARD_HTTP_PORTS:
                            threats.append({
                                "code": "PROTOCOL_PORT_MISMATCH",
                                "severity": "LOW",
                                "detail": f"Plaintext HTTP observed on non-standard port {event['dst_port']}",
                            })
                    else:
                        # DNS over TCP fallback (2-byte length prefix)
                        if (event["src_port"] in STANDARD_DNS_PORTS or event["dst_port"] in STANDARD_DNS_PORTS) and len(payload) > 14:
                            dns_len = struct.unpack("!H", payload[:2])[0]
                            dns_meta = _parse_dns_metadata(payload[2:2 + dns_len]) if dns_len <= len(payload) - 2 else None
                            if dns_meta:
                                event["app_protocol"] = "DNS"
                                event["identification_method"] = "signature"
                                event["payload_inspected"] = True
                                event["metadata"].update(dns_meta)
                                first_q = dns_meta["queries"][0]["name"] if dns_meta["queries"] else "unknown"
                                event["summary"] = f"DNS/TCP {dns_meta['qr']} {first_q}"
                        if event["app_protocol"] == "UNKNOWN":
                            svc = WELL_KNOWN_TCP_PORTS.get(event["dst_port"]) or WELL_KNOWN_TCP_PORTS.get(event["src_port"])
                            if svc:
                                event["metadata"]["service_hint"] = svc
                            if svc and len(payload) > 0:
                                event["app_protocol"] = svc
                                event["identification_method"] = "port"
                                if svc in ("TLS", "SSH", "SMTPS", "IMAPS", "POP3S", "MQTTS"):
                                    event["encrypted_payload"] = True
                                    event["payload_inspected"] = False
                            else:
                                # Zero-payload TCP control frames (SYN/ACK/FIN/RST) must NOT inflate L7 HTTP/TLS counts.
                                event["app_protocol"] = "TCP"
                                event["identification_method"] = "header"
                                if svc in ("TLS", "SSH", "SMTPS", "IMAPS", "POP3S", "MQTTS"):
                                    event["encrypted_payload"] = True
                                    event["payload_inspected"] = False
                            hint_txt = f" ({svc}?)" if svc and event["app_protocol"] == "TCP" else ""
                            event["summary"] = f"{event['app_protocol']}{hint_txt} {event['src_ip']}:{event['src_port']} -> {event['dst_ip']}:{event['dst_port']} [{event['metadata']['tcp_flags']}]"

                elif isinstance(l4, dpkt.udp.UDP):
                    event["l4_protocol"] = "UDP"
                    event["src_port"] = int(l4.sport)
                    event["dst_port"] = int(l4.dport)
                    payload = bytes(l4.data or b"")
                    event["metadata"]["payload_bytes"] = len(payload)

                    dns_meta = None
                    dhcp_meta = None
                    if event["src_port"] in STANDARD_DNS_PORTS or event["dst_port"] in STANDARD_DNS_PORTS:
                        dns_meta = _parse_dns_metadata(payload)
                    if not dns_meta and (event["src_port"] in (67, 68) or event["dst_port"] in (67, 68)):
                        dhcp_meta = _parse_dhcp_metadata(payload)

                    if dns_meta:
                        event["app_protocol"] = "DNS"
                        event["identification_method"] = "signature"
                        event["payload_inspected"] = True
                        event["metadata"].update(dns_meta)
                        first_q = dns_meta["queries"][0]["name"] if dns_meta["queries"] else "unknown"
                        first_t = dns_meta["queries"][0]["type"] if dns_meta["queries"] else ""
                        event["summary"] = f"DNS {dns_meta['qr']} {first_t} {first_q}"
                        # Tunneling heuristic
                        for q in dns_meta["queries"]:
                            qn = q["name"]
                            labels = qn.split(".")
                            longest = max(labels, key=len) if labels else ""
                            ent = _shannon_entropy(longest)
                            if (len(longest) >= 28 and ent >= 3.8) or len(qn) > 120:
                                threats.append({
                                    "code": "DNS_TUNNELING_SUSPECT",
                                    "severity": "HIGH",
                                    "detail": f"High-entropy/long DNS label (len={len(longest)}, H={ent:.2f}) in {qn[:64]}",
                                })
                                break
                        if event["dst_port"] not in STANDARD_DNS_PORTS and event["src_port"] not in STANDARD_DNS_PORTS:
                            threats.append({
                                "code": "PROTOCOL_PORT_MISMATCH",
                                "severity": "LOW",
                                "detail": f"DNS message observed on non-standard port {event['dst_port']}",
                            })
                    elif dhcp_meta:
                        event["app_protocol"] = "DHCP"
                        event["identification_method"] = "signature"
                        event["payload_inspected"] = True
                        event["metadata"].update(dhcp_meta)
                        event["summary"] = f"DHCP {dhcp_meta['msg_type']} mac={dhcp_meta['client_mac']} host={dhcp_meta.get('hostname') or '-'}"
                        if (
                            dhcp_meta["msg_type"] in ("DISCOVER", "REQUEST")
                            and dhcp_meta["client_mac"]
                            and event["src_mac"]
                            and dhcp_meta["client_mac"] != event["src_mac"]
                        ):
                            threats.append({
                                "code": "DHCP_MAC_MISMATCH",
                                "severity": "HIGH",
                                "detail": f"DHCP chaddr {dhcp_meta['client_mac']} != Ethernet src {event['src_mac']}",
                            })
                    else:
                        svc = WELL_KNOWN_UDP_PORTS.get(event["dst_port"]) or WELL_KNOWN_UDP_PORTS.get(event["src_port"])
                        if svc:
                            event["app_protocol"] = svc
                            event["identification_method"] = "port"
                            if svc == "QUIC":
                                event["encrypted_payload"] = True
                                event["payload_inspected"] = False
                        else:
                            event["app_protocol"] = "UDP"
                        event["summary"] = f"{event['app_protocol']} {event['src_ip']}:{event['src_port']} -> {event['dst_ip']}:{event['dst_port']} ({len(payload)}B)"

                elif isinstance(l4, (dpkt.icmp.ICMP, dpkt.icmp6.ICMP6)):
                    event["l4_protocol"] = "ICMPv6" if isinstance(l4, dpkt.icmp6.ICMP6) else "ICMP"
                    event["app_protocol"] = event["l4_protocol"]
                    event["payload_inspected"] = True
                    event["metadata"]["icmp_type"] = int(l4.type)
                    event["metadata"]["icmp_code"] = int(l4.code)
                    event["summary"] = f"{event['l4_protocol']} type={l4.type} code={l4.code} {event['src_ip']} -> {event['dst_ip']}"
                else:
                    event["l4_protocol"] = f"IP_PROTO_{getattr(data, 'p', getattr(data, 'nxt', 0))}"
                    event["app_protocol"] = event["l4_protocol"]
                    event["summary"] = f"{event['l3_protocol']} {event['src_ip']} -> {event['dst_ip']} ({event['l4_protocol']})"
            else:
                event["summary"] = f"Ethernet {event['eth_type']} {event['src_mac']} -> {event['dst_mac']}"

            # Canonical bidirectional session key
            if event["src_ip"] and event["dst_ip"]:
                skey, sid = _canonical_session_key(
                    event["src_ip"], event["src_port"], event["dst_ip"], event["dst_port"], event["l4_protocol"]
                )
                event["session_key"] = skey
                event["session_id"] = sid

            # Severity calculation
            event["threats"] = threats
            if any(t["severity"] == "HIGH" for t in threats):
                event["severity"] = "HIGH"
            elif any(t["severity"] == "MEDIUM" for t in threats):
                event["severity"] = "MEDIUM"
            elif threats:
                event["severity"] = "LOW"

            sess_snapshot, _ = self._update_session(event)
            elapsed_us = (time.perf_counter() - t0) * 1_000_000.0

            with self._lock:
                self.packets_processed += 1
                self.events_emitted += 1
                self.protocol_counts[event["app_protocol"]] += 1
                if event["encrypted_payload"]:
                    self.encrypted_events += 1
                else:
                    self.plaintext_events += 1
                if threats:
                    self.threats_detected += len(threats)
                    for t in threats:
                        self.threat_counts[t["code"]] += 1
                self._latency_total_us += elapsed_us
                self._latency_count += 1
                if elapsed_us > self._latency_max_us:
                    self._latency_max_us = elapsed_us

            return event, sess_snapshot
        except Exception as exc:
            logger.debug(f"DPI decode error: {exc}")
            with self._lock:
                self.parse_errors += 1
            return None, None


# ---------------------------------------------------------------------------
# SQLite Persistence Store (DELETE rollback journal for read-only API safety)
# ---------------------------------------------------------------------------

class DpiEventStore:
    """Thread-safe bounded SQLite store (DELETE rollback journal) for DPI events and sessions.

    R-A131-05: Uses journal_mode=DELETE with synchronous=FULL so read-only API readers
    (e.g. group sdn-api-readers on a 2750 directory with 0640 DB file) never need to create
    WAL -shm shared-memory files or hold directory write permission.
    """

    def __init__(
        self,
        db_path: str,
        max_events: int = MAX_DB_EVENTS_DEFAULT,
        max_sessions: int = MAX_DB_SESSIONS_DEFAULT,
        read_only: bool = False,
        prune_every_flushes: int = PRUNE_EVERY_FLUSHES_DEFAULT,
    ):
        self.db_path = db_path
        self.max_events = max(100, int(max_events))
        self.max_sessions = max(100, int(max_sessions))
        self.read_only = bool(read_only)
        self.prune_every_flushes = max(1, int(prune_every_flushes))
        self._flush_count = 0
        self._journal_mode = "unknown"
        self._lock = threading.Lock()
        if not self.read_only:
            parent = os.path.dirname(os.path.abspath(db_path))
            os.makedirs(parent, exist_ok=True)
            self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        if self.read_only:
            abs_path = os.path.abspath(self.db_path)
            uri = f"file:{quote(abs_path)}?mode=ro"
            conn = sqlite3.connect(uri, uri=True, timeout=5.0)
            try:
                conn.row_factory = sqlite3.Row
                conn.execute("PRAGMA query_only=ON;")
                conn.execute("PRAGMA busy_timeout=5000;")
                return conn
            except Exception:
                conn.close()
                raise
        conn = sqlite3.connect(self.db_path, timeout=5.0)
        try:
            conn.row_factory = sqlite3.Row
            conn.execute("PRAGMA busy_timeout=5000;")
            conn.execute("PRAGMA synchronous=FULL;")
            return conn
        except Exception:
            conn.close()
            raise

    def _init_schema(self) -> None:
        with self._lock:
            conn = self._connect()
            try:
                # R-A131-05.1: Migrate journal_mode to DELETE once during writable init
                # (after busy_timeout=5000 is active), never on every _connect() or read-only path.
                cur_mode = str(conn.execute("PRAGMA journal_mode;").fetchone()[0]).lower()
                if cur_mode != "delete":
                    new_mode = str(conn.execute("PRAGMA journal_mode=DELETE;").fetchone()[0]).lower()
                    if new_mode != "delete":
                        raise sqlite3.OperationalError(
                            f"Failed to migrate DPI SQLite DB {self.db_path} from {cur_mode!r} to 'delete' (got {new_mode!r})"
                        )
                    self._journal_mode = new_mode
                else:
                    self._journal_mode = cur_mode

                conn.executescript(
                    """
                    CREATE TABLE IF NOT EXISTS dpi_events (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        timestamp REAL NOT NULL,
                        session_id TEXT,
                        vlan_id INTEGER,
                        src_mac TEXT,
                        dst_mac TEXT,
                        src_ip TEXT,
                        dst_ip TEXT,
                        src_port INTEGER,
                        dst_port INTEGER,
                        l3_protocol TEXT,
                        l4_protocol TEXT,
                        app_protocol TEXT,
                        identification_method TEXT,
                        encrypted_payload INTEGER DEFAULT 0,
                        payload_inspected INTEGER DEFAULT 0,
                        packet_length INTEGER DEFAULT 0,
                        severity TEXT DEFAULT 'INFO',
                        summary TEXT,
                        metadata_json TEXT,
                        threats_json TEXT
                    );
                    CREATE INDEX IF NOT EXISTS idx_dpi_events_ts ON dpi_events(timestamp DESC);
                    CREATE INDEX IF NOT EXISTS idx_dpi_events_proto ON dpi_events(app_protocol);
                    CREATE INDEX IF NOT EXISTS idx_dpi_events_session ON dpi_events(session_id);
                    CREATE INDEX IF NOT EXISTS idx_dpi_events_sev ON dpi_events(severity);

                    CREATE TABLE IF NOT EXISTS dpi_sessions (
                        session_id TEXT PRIMARY KEY,
                        session_key TEXT,
                        src_ip TEXT,
                        src_port INTEGER,
                        dst_ip TEXT,
                        dst_port INTEGER,
                        l4_protocol TEXT,
                        app_protocol TEXT,
                        protocols_json TEXT,
                        first_seen REAL,
                        last_seen REAL,
                        duration_ms REAL,
                        packet_count INTEGER,
                        byte_count INTEGER,
                        encrypted INTEGER DEFAULT 0,
                        sni_json TEXT,
                        dns_json TEXT,
                        http_hosts_json TEXT,
                        threats_json TEXT
                    );
                    CREATE INDEX IF NOT EXISTS idx_dpi_sessions_last ON dpi_sessions(last_seen DESC);

                    CREATE TABLE IF NOT EXISTS dpi_stats (
                        id INTEGER PRIMARY KEY CHECK (id = 1),
                        updated_at REAL NOT NULL,
                        stats_json TEXT NOT NULL
                    );
                    """
                )
                # Safe additive schema migration for pre-A1.3.1 DB files
                cols = {r[1] for r in conn.execute("PRAGMA table_info(dpi_events)").fetchall()}
                if "vlan_id" not in cols:
                    conn.execute("ALTER TABLE dpi_events ADD COLUMN vlan_id INTEGER")
                conn.commit()
            finally:
                conn.close()

    def checkpoint_passive(self) -> Optional[Tuple[int, int, int]]:
        """No-op in DELETE rollback-journal mode (kept for API compatibility)."""
        if self.read_only:
            return None
        return (0, 0, 0)

    def write_batch(
        self,
        events: Iterable[Dict[str, Any]],
        sessions: Iterable[Dict[str, Any]],
        stats: Optional[Dict[str, Any]] = None,
    ) -> int:
        if self.read_only:
            raise PermissionError("DpiEventStore opened in read_only mode cannot write batches")
        ev_list = list(events)
        sess_map: Dict[str, Dict[str, Any]] = {}
        for s in sessions:
            if s and s.get("session_id"):
                sess_map[s["session_id"]] = s
        if not ev_list and not sess_map and stats is None:
            return 0
        with self._lock:
            do_prune = ((self._flush_count + 1) % self.prune_every_flushes == 0)
            conn = self._connect()
            try:
                if ev_list:
                    conn.executemany(
                        """
                        INSERT INTO dpi_events (
                            timestamp, session_id, vlan_id, src_mac, dst_mac, src_ip, dst_ip,
                            src_port, dst_port, l3_protocol, l4_protocol, app_protocol,
                            identification_method, encrypted_payload, payload_inspected,
                            packet_length, severity, summary, metadata_json, threats_json
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        [
                            (
                                float(e["timestamp"]),
                                e.get("session_id") or "",
                                int(e["vlan_id"]) if e.get("vlan_id") is not None else None,
                                e.get("src_mac") or "",
                                e.get("dst_mac") or "",
                                e.get("src_ip") or "",
                                e.get("dst_ip") or "",
                                int(e.get("src_port") or 0),
                                int(e.get("dst_port") or 0),
                                e.get("l3_protocol") or "",
                                e.get("l4_protocol") or "",
                                e.get("app_protocol") or "",
                                e.get("identification_method") or "header",
                                1 if e.get("encrypted_payload") else 0,
                                1 if e.get("payload_inspected") else 0,
                                int(e.get("packet_length") or 0),
                                e.get("severity") or "INFO",
                                (e.get("summary") or "")[:300],
                                json.dumps(e.get("metadata") or {}, separators=(",", ":")),
                                json.dumps(e.get("threats") or [], separators=(",", ":")),
                            )
                            for e in ev_list
                        ],
                    )
                    if do_prune:
                        cutoff_row = conn.execute(
                            "SELECT id FROM dpi_events ORDER BY id DESC LIMIT 1 OFFSET ?",
                            (self.max_events,),
                        ).fetchone()
                        if cutoff_row:
                            conn.execute("DELETE FROM dpi_events WHERE id <= ?", (int(cutoff_row[0]),))

                if sess_map:
                    conn.executemany(
                        """
                        INSERT INTO dpi_sessions (
                            session_id, session_key, src_ip, src_port, dst_ip, dst_port,
                            l4_protocol, app_protocol, protocols_json, first_seen, last_seen,
                            duration_ms, packet_count, byte_count, encrypted,
                            sni_json, dns_json, http_hosts_json, threats_json
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        ON CONFLICT(session_id) DO UPDATE SET
                            app_protocol=excluded.app_protocol,
                            protocols_json=excluded.protocols_json,
                            last_seen=excluded.last_seen,
                            duration_ms=excluded.duration_ms,
                            packet_count=excluded.packet_count,
                            byte_count=excluded.byte_count,
                            encrypted=excluded.encrypted,
                            sni_json=excluded.sni_json,
                            dns_json=excluded.dns_json,
                            http_hosts_json=excluded.http_hosts_json,
                            threats_json=excluded.threats_json
                        """,
                        [
                            (
                                s["session_id"],
                                s.get("session_key") or "",
                                s.get("src_ip") or "",
                                int(s.get("src_port") or 0),
                                s.get("dst_ip") or "",
                                int(s.get("dst_port") or 0),
                                s.get("l4_protocol") or "",
                                s.get("app_protocol") or "",
                                json.dumps(s.get("protocols") or []),
                                float(s.get("first_seen") or 0.0),
                                float(s.get("last_seen") or 0.0),
                                float(s.get("duration_ms") or 0.0),
                                int(s.get("packet_count") or 0),
                                int(s.get("byte_count") or 0),
                                1 if s.get("encrypted") else 0,
                                json.dumps(s.get("sni_list") or []),
                                json.dumps(s.get("dns_names") or []),
                                json.dumps(s.get("http_hosts") or []),
                                json.dumps(s.get("threats") or []),
                            )
                            for s in sess_map.values()
                        ],
                    )
                    if do_prune:
                        # R-A131-03: Deterministic tie-breaker using rowid so identical last_seen bursts stay bounded.
                        conn.execute(
                            """
                            DELETE FROM dpi_sessions WHERE rowid NOT IN (
                                SELECT rowid FROM dpi_sessions ORDER BY last_seen DESC, rowid DESC LIMIT ?
                            )
                            """,
                            (self.max_sessions,),
                        )

                if stats is not None:
                    conn.execute(
                        """
                        INSERT INTO dpi_stats (id, updated_at, stats_json)
                        VALUES (1, ?, ?)
                        ON CONFLICT(id) DO UPDATE SET updated_at=excluded.updated_at, stats_json=excluded.stats_json
                        """,
                        (time.time(), json.dumps(stats, separators=(",", ":"))),
                    )

                conn.commit()
                self._flush_count += 1
                return len(ev_list)
            finally:
                conn.close()

    def query_events(
        self,
        limit: int = 100,
        protocol: Optional[str] = None,
        src_ip: Optional[str] = None,
        dst_ip: Optional[str] = None,
        session_id: Optional[str] = None,
        threat_only: bool = False,
        since_ts: Optional[float] = None,
    ) -> List[Dict[str, Any]]:
        clauses = []
        params: List[Any] = []
        if protocol:
            clauses.append("UPPER(app_protocol) = ?")
            params.append(protocol.strip().upper())
        if src_ip:
            clauses.append("src_ip = ?")
            params.append(src_ip.strip())
        if dst_ip:
            clauses.append("dst_ip = ?")
            params.append(dst_ip.strip())
        if session_id:
            clauses.append("session_id = ?")
            params.append(session_id.strip())
        if threat_only:
            clauses.append("threats_json != '[]'")
        if since_ts is not None:
            clauses.append("timestamp >= ?")
            params.append(float(since_ts))
        where = ("WHERE " + " AND ".join(clauses)) if clauses else ""
        lim = max(1, min(int(limit), 500))
        params.append(lim)

        if self.read_only and not os.path.exists(self.db_path):
            return []
        conn = self._connect()
        try:
            rows = conn.execute(
                f"SELECT * FROM dpi_events {where} ORDER BY id DESC LIMIT ?",
                params,
            ).fetchall()
            out = []
            for r in rows:
                rkeys = r.keys()
                out.append({
                    "id": r["id"],
                    "timestamp": r["timestamp"],
                    "session_id": r["session_id"],
                    "vlan_id": r["vlan_id"] if "vlan_id" in rkeys else None,
                    "src_mac": r["src_mac"],
                    "dst_mac": r["dst_mac"],
                    "src_ip": r["src_ip"],
                    "dst_ip": r["dst_ip"],
                    "src_port": r["src_port"],
                    "dst_port": r["dst_port"],
                    "l3_protocol": r["l3_protocol"],
                    "l4_protocol": r["l4_protocol"],
                    "app_protocol": r["app_protocol"],
                    "identification_method": r["identification_method"],
                    "encrypted_payload": bool(r["encrypted_payload"]),
                    "payload_inspected": bool(r["payload_inspected"]),
                    "packet_length": r["packet_length"],
                    "severity": r["severity"],
                    "summary": r["summary"],
                    "metadata": json.loads(r["metadata_json"] or "{}"),
                    "threats": json.loads(r["threats_json"] or "[]"),
                })
            return out
        finally:
            conn.close()

    def query_sessions(
        self,
        limit: int = 100,
        protocol: Optional[str] = None,
        threat_only: bool = False,
    ) -> List[Dict[str, Any]]:
        clauses = []
        params: List[Any] = []
        if protocol:
            clauses.append("UPPER(app_protocol) = ?")
            params.append(protocol.strip().upper())
        if threat_only:
            clauses.append("threats_json != '[]'")
        where = ("WHERE " + " AND ".join(clauses)) if clauses else ""
        lim = max(1, min(int(limit), 500))
        params.append(lim)

        if self.read_only and not os.path.exists(self.db_path):
            return []
        conn = self._connect()
        try:
            rows = conn.execute(
                f"SELECT * FROM dpi_sessions {where} ORDER BY last_seen DESC LIMIT ?",
                params,
            ).fetchall()
            out = []
            for r in rows:
                out.append({
                    "session_id": r["session_id"],
                    "session_key": r["session_key"],
                    "src_ip": r["src_ip"],
                    "src_port": r["src_port"],
                    "dst_ip": r["dst_ip"],
                    "dst_port": r["dst_port"],
                    "l4_protocol": r["l4_protocol"],
                    "app_protocol": r["app_protocol"],
                    "protocols": json.loads(r["protocols_json"] or "[]"),
                    "first_seen": r["first_seen"],
                    "last_seen": r["last_seen"],
                    "duration_ms": r["duration_ms"],
                    "packet_count": r["packet_count"],
                    "byte_count": r["byte_count"],
                    "encrypted": bool(r["encrypted"]),
                    "sni_list": json.loads(r["sni_json"] or "[]"),
                    "dns_names": json.loads(r["dns_json"] or "[]"),
                    "http_hosts": json.loads(r["http_hosts_json"] or "[]"),
                    "threats": json.loads(r["threats_json"] or "[]"),
                })
            return out
        finally:
            conn.close()

    def read_stats(self) -> Dict[str, Any]:
        if self.read_only and not os.path.exists(self.db_path):
            return {
                "pipeline_active": False,
                "stats_updated_at": None,
                "stats_age_seconds": None,
                "db_path": self.db_path,
                "stored_events": 0,
                "stored_sessions": 0,
                "stored_threat_events": 0,
                "read_only": True,
                "encrypted_payload_inspected": False,
            }
        conn = self._connect()
        try:
            row = conn.execute("SELECT updated_at, stats_json FROM dpi_stats WHERE id = 1").fetchone()
            ev_count = conn.execute("SELECT COUNT(*) FROM dpi_events").fetchone()[0]
            sess_count = conn.execute("SELECT COUNT(*) FROM dpi_sessions").fetchone()[0]
            threat_ev_count = conn.execute("SELECT COUNT(*) FROM dpi_events WHERE threats_json != '[]'").fetchone()[0]
            base: Dict[str, Any] = {}
            updated_at = 0.0
            if row:
                updated_at = float(row["updated_at"])
                base = json.loads(row["stats_json"] or "{}")
            now = time.time()
            age_s = round(max(0.0, now - updated_at), 2) if updated_at else None
            return {
                **base,
                "pipeline_active": bool(updated_at and (now - updated_at) < 15.0),
                "stats_updated_at": updated_at or None,
                "stats_age_seconds": age_s,
                "db_path": self.db_path,
                "stored_events": int(ev_count),
                "stored_sessions": int(sess_count),
                "stored_threat_events": int(threat_ev_count),
                "encrypted_payload_inspected": False,
            }
        finally:
            conn.close()


# ---------------------------------------------------------------------------
# Bounded Async Pipeline
# ---------------------------------------------------------------------------

class DpiPipeline:
    """Bounded producer-consumer DPI pipeline feeding DpiEngine -> DpiEventStore."""

    def __init__(
        self,
        store: DpiEventStore,
        queue_capacity: int = MAX_QUEUE_DEFAULT,
        max_sessions: int = MAX_SESSIONS_DEFAULT,
        flush_interval_s: float = 0.5,
        batch_size: int = 64,
        capture_interface: str = "mirror0",
        max_flush_retries: int = 3,
        max_buffered_events: int = 2048,
        max_buffered_sessions: int = 2048,
        retry_backoff_base_s: float = 0.25,
    ):
        self.store = store
        self.queue_capacity = max(16, int(queue_capacity))
        self.packet_queue: "queue.Queue[Tuple[float, bytes]]" = queue.Queue(maxsize=self.queue_capacity)
        self.engine = DpiEngine(max_sessions=max_sessions)
        self.flush_interval_s = flush_interval_s
        self.batch_size = batch_size
        self.capture_interface = capture_interface
        self.max_flush_retries = max(1, int(max_flush_retries))
        self.max_buffered_events = max(64, int(max_buffered_events))
        self.max_buffered_sessions = max(64, int(max_buffered_sessions))
        self.retry_backoff_base_s = max(0.01, float(retry_backoff_base_s))
        self.flush_failures = 0
        self.flush_retries = 0
        self.dropped_after_retries = 0
        self._stop = threading.Event()
        self._worker: Optional[threading.Thread] = None

    def start(self) -> None:
        if self._worker and self._worker.is_alive():
            return
        self._stop.clear()
        self._worker = threading.Thread(target=self._run, name="dpi-worker", daemon=True)
        self._worker.start()

    def stop(self, timeout: float = 6.5) -> bool:
        """Signal shutdown and wait up to `timeout` (>= 6s covers 5s SQLite busy_timeout).

        Returns True if the worker thread exited cleanly within timeout, False otherwise.
        """
        self._stop.set()
        if self._worker:
            self._worker.join(timeout=timeout)
            if self._worker.is_alive():
                logger.warning(
                    f"DPI worker thread still alive after stop(timeout={timeout:.1f}s); "
                    "in-flight SQLite operation may still be completing."
                )
                return False
        return True

    def enqueue(self, raw_frame: bytes, timestamp: Optional[float] = None) -> bool:
        ts = float(timestamp if timestamp is not None else time.time())
        try:
            self.packet_queue.put_nowait((ts, raw_frame))
            return True
        except queue.Full:
            self.engine.record_drop(1)
            return False

    def _attach_pipeline_stats(self, stats: Dict[str, Any]) -> Dict[str, Any]:
        stats["capture_interface"] = self.capture_interface
        stats["flush_failures"] = self.flush_failures
        stats["flush_retries"] = self.flush_retries
        stats["dropped_after_retries"] = self.dropped_after_retries
        return stats

    def _run(self) -> None:
        ev_buf: List[Dict[str, Any]] = []
        sess_buf: Dict[str, Dict[str, Any]] = {}
        init_mono = time.monotonic()
        last_flush_mono = init_mono
        last_expire_mono = init_mono
        next_retry_mono = 0.0
        flush_idx = 0
        consecutive_flush_failures = 0

        while not self._stop.is_set() or not self.packet_queue.empty():
            try:
                ts, raw_frame = self.packet_queue.get(timeout=0.1)
                event, sess = self.engine.inspect_frame(raw_frame, timestamp=ts)
                if event is not None:
                    ev_buf.append(event)
                if sess is not None:
                    sess_buf[sess["session_id"]] = sess
            except queue.Empty:
                pass

            mono_now = time.monotonic()
            if (mono_now - last_expire_mono) >= 30.0:
                self.engine.expire_idle_sessions(now_ts=time.time())
                last_expire_mono = mono_now

            due_flush = (len(ev_buf) >= self.batch_size or (mono_now - last_flush_mono) >= self.flush_interval_s)
            if due_flush and mono_now >= next_retry_mono:
                stats = self._attach_pipeline_stats(
                    self.engine.get_stats(
                        queue_depth=self.packet_queue.qsize(),
                        queue_capacity=self.queue_capacity,
                    )
                )
                try:
                    self.store.write_batch(ev_buf, sess_buf.values(), stats=stats)
                    post_mono = time.monotonic()
                    flush_idx += 1
                    consecutive_flush_failures = 0
                    next_retry_mono = 0.0
                    ev_buf.clear()
                    sess_buf.clear()
                    if flush_idx % 60 == 0:
                        self.store.checkpoint_passive()
                except Exception as exc:
                    post_mono = time.monotonic()
                    self.flush_failures += 1
                    consecutive_flush_failures += 1
                    within_budget = (
                        not self._stop.is_set()
                        and consecutive_flush_failures < self.max_flush_retries
                        and len(ev_buf) < self.max_buffered_events
                        and len(sess_buf) < self.max_buffered_sessions
                    )
                    if within_budget:
                        self.flush_retries += 1
                        backoff_s = min(2.0, self.retry_backoff_base_s * (2 ** (consecutive_flush_failures - 1)))
                        next_retry_mono = post_mono + backoff_s
                        logger.warning(
                            f"DPI DB flush failed (attempt {consecutive_flush_failures}/{self.max_flush_retries}, "
                            f"backoff={backoff_s:.2f}s); retaining {len(ev_buf)} events and {len(sess_buf)} sessions: {exc}"
                        )
                    else:
                        dropped = len(ev_buf)
                        self.dropped_after_retries += dropped
                        if dropped:
                            self.engine.record_drop(dropped)
                        logger.error(
                            f"DPI DB flush failed after {consecutive_flush_failures} attempts "
                            f"(dropped_events={dropped}): {exc}"
                        )
                        ev_buf.clear()
                        sess_buf.clear()
                        consecutive_flush_failures = 0
                        next_retry_mono = 0.0
                last_flush_mono = post_mono

        # Final drain flush (single bounded attempt when stopping)
        if ev_buf or sess_buf:
            stats = self._attach_pipeline_stats(
                self.engine.get_stats(
                    queue_depth=self.packet_queue.qsize(),
                    queue_capacity=self.queue_capacity,
                )
            )
            try:
                self.store.write_batch(ev_buf, sess_buf.values(), stats=stats)
            except Exception as exc:
                self.flush_failures += 1
                self.dropped_after_retries += len(ev_buf)
                if ev_buf:
                    self.engine.record_drop(len(ev_buf))
                logger.error(f"DPI final DB flush failed (dropped_events={len(ev_buf)}): {exc}")

