#!/usr/bin/env python3
"""
East-West Traffic Analysis (G5 - Gap 5)
Detects lateral movement, attack chains, and multi-flow correlations

Features:
- Conversation tracking (multi-flow sessions)
- Attack chain detection (3+ hop sequences)
- Lateral movement detection
- DNS query correlation
- Data exfiltration pattern detection
"""

import json
import logging
from typing import Dict, List, Set, Tuple, Optional
from collections import defaultdict
from datetime import datetime, timedelta
from dataclasses import dataclass, field
from enum import Enum

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)


class AttackChainType(Enum):
    """Types of detected attack chains"""
    RECONNAISSANCE = "reconnaissance"
    LATERAL_MOVEMENT = "lateral_movement"
    DATA_EXFILTRATION = "data_exfiltration"
    PRIVILEGE_ESCALATION = "privilege_escalation"
    PERSISTENCE = "persistence"


@dataclass
class NetworkConversation:
    """Track a multi-flow conversation between hosts"""
    initiator_ip: str
    initiator_device: str
    involved_ips: Set[str] = field(default_factory=set)
    flow_count: int = 0
    total_bytes: int = 0
    protocols: Set[str] = field(default_factory=set)
    start_time: datetime = field(default_factory=datetime.now)
    last_activity: datetime = field(default_factory=datetime.now)
    suspicious_score: float = 0.0
    attack_chain: List[str] = field(default_factory=list)
    
    def duration_seconds(self) -> float:
        """Get conversation duration"""
        return (self.last_activity - self.start_time).total_seconds()
    
    def to_dict(self) -> Dict:
        return {
            "initiator": self.initiator_ip,
            "connected_hosts": list(self.involved_ips),
            "flows": self.flow_count,
            "bytes": self.total_bytes,
            "protocols": list(self.protocols),
            "duration_seconds": self.duration_seconds(),
            "suspicious_score": self.suspicious_score,
            "attack_chain": self.attack_chain
        }


@dataclass
class AttackChain:
    """Detected attack chain across multiple flows"""
    chain_id: str
    type: AttackChainType
    hop_sequence: List[str]  # [src1, dst1, src2, dst2, ...]
    confidence: float  # 0-1
    start_time: datetime = field(default_factory=datetime.now)
    indicators: List[str] = field(default_factory=list)
    flows_involved: List[str] = field(default_factory=list)
    
    def to_dict(self) -> Dict:
        return {
            "id": self.chain_id,
            "type": self.type.value,
            "hops": self.hop_sequence,
            "confidence": self.confidence,
            "indicators": self.indicators,
            "flows": len(self.flows_involved)
        }


class EastWestTrafficAnalyzer:
    """Analyze internal (east-west) traffic for attacks"""
    
    def __init__(self, conversation_timeout_minutes: int = 30):
        self.conversations: Dict[str, NetworkConversation] = {}
        self.detected_chains: List[AttackChain] = []
        self.conversation_timeout = timedelta(minutes=conversation_timeout_minutes)
        
        # Tracking
        self.dns_queries: Dict[str, List[str]] = defaultdict(list)  # IP -> [domains]
        self.sensitive_ports = {22, 3306, 1433, 5432, 5984, 27017}  # SSH, DB, etc
        self.outbound_suspicious = defaultdict(int)  # IP -> count
        
        logger.info(f"🔄 East-West analyzer initialized "
                   f"(timeout: {conversation_timeout_minutes}m)")
    
    def track_flow(self, flow: Dict) -> Optional[str]:
        """Track a flow as part of a conversation"""
        
        src_ip = flow.get('src_ip')
        dst_ip = flow.get('dst_ip')
        dst_port = flow.get('dst_port', 0)
        protocol = flow.get('protocol', 'tcp').lower()
        bytes_total = flow.get('bytes_total', 0)
        
        if not src_ip or not dst_ip:
            return None
        
        # Skip traffic from/to external networks (east-west only)
        # In real deployment, would check against network boundaries
        if src_ip.startswith('10.') or src_ip.startswith('192.168.'):
            # Internal traffic - analyze
            pass
        else:
            return None  # External traffic, not east-west
        
        # Create conversation key
        conv_key = f"{src_ip}->{dst_ip}"
        
        if conv_key not in self.conversations:
            self.conversations[conv_key] = NetworkConversation(
                initiator_ip=src_ip,
                initiator_device=src_ip
            )
        
        conv = self.conversations[conv_key]
        conv.involved_ips.add(src_ip)
        conv.involved_ips.add(dst_ip)
        conv.flow_count += 1
        conv.total_bytes += bytes_total
        conv.protocols.add(protocol)
        conv.last_activity = datetime.now()
        
        # Score suspicious behavior
        suspicious = self._calculate_suspicious_score(src_ip, dst_ip, dst_port, bytes_total)
        conv.suspicious_score = max(conv.suspicious_score, suspicious)
        
        return conv_key
    
    def _calculate_suspicious_score(self, src_ip: str, dst_ip: str, 
                                    dst_port: int, bytes_total: int) -> float:
        """Calculate suspicion score for a flow"""
        
        score = 0.0
        
        # Port-based scoring
        if dst_port in self.sensitive_ports:
            score += 0.2  # Accessing database/SSH is suspicious
        
        if dst_port < 1024 and dst_port not in [80, 443, 22, 21]:
            score += 0.15  # Accessing privileged ports
        
        # Data volume scoring
        if bytes_total > 100_000_000:  # > 100MB
            score += 0.25  # Large data transfer = possible exfiltration
        elif bytes_total > 10_000_000:  # > 10MB
            score += 0.15
        
        # Lateral movement indicators
        for prev_conv in self.conversations.values():
            if prev_conv.initiator_ip == src_ip and src_ip != dst_ip:
                # Source was previously targeted, now attacking another host
                score += 0.2
        
        return min(score, 1.0)
    
    def detect_lateral_movement(self) -> List[AttackChain]:
        """Detect lateral movement patterns (3+ hops)"""
        
        detected = []
        
        # Find conversations with multiple connections from same source
        source_targets: Dict[str, List[str]] = defaultdict(list)
        
        for conv_key, conv in self.conversations.items():
            src = conv.initiator_ip
            dst = conv_key.split('->')[1] if '->' in conv_key else None
            
            if dst:
                source_targets[src].append(dst)
        
        # Check for chains: src -> dst1 -> dst2 -> ...
        for src_ip, targets in source_targets.items():
            if len(targets) >= 3:
                # Multiple targets = lateral movement possible
                chain_id = f"lateral_{src_ip}_{len(detected)}"
                
                chain = AttackChain(
                    chain_id=chain_id,
                    type=AttackChainType.LATERAL_MOVEMENT,
                    hop_sequence=[src_ip] + targets[:3],  # First 3 hops
                    confidence=0.85 if len(targets) >= 5 else 0.70
                )
                
                chain.indicators = [
                    f"Source {src_ip} connected to {len(targets)} distinct hosts",
                    f"Suggests lateral movement / network reconnaissance"
                ]
                
                detected.append(chain)
                logger.warning(f"⚠️  LATERAL MOVEMENT detected: {src_ip} -> {targets[:3]}")
        
        return detected
    
    def detect_reconnaissance(self) -> List[AttackChain]:
        """Detect reconnaissance (port scanning, network mapping)"""
        
        detected = []
        
        # Count unique destinations per source
        source_dest_count: Dict[str, Set[str]] = defaultdict(set)
        
        for conv_key, conv in self.conversations.items():
            src = conv.initiator_ip
            dst = conv_key.split('->')[1] if '->' in conv_key else None
            if dst:
                source_dest_count[src].add(dst)
        
        # Multiple targets = scanning
        for src_ip, destinations in source_dest_count.items():
            if len(destinations) > 10:  # Scanning many hosts
                chain = AttackChain(
                    chain_id=f"recon_{src_ip}",
                    type=AttackChainType.RECONNAISSANCE,
                    hop_sequence=[src_ip] + list(destinations)[:5],
                    confidence=0.75
                )
                
                chain.indicators = [
                    f"Source {src_ip} scanned {len(destinations)} hosts",
                    "Indicates network reconnaissance/mapping"
                ]
                
                detected.append(chain)
                logger.warning(f"🔎 RECONNAISSANCE detected: {src_ip} scanned {len(destinations)} hosts")
        
        return detected
    
    def detect_data_exfiltration(self) -> List[AttackChain]:
        """Detect data exfiltration (high outbound data volume)"""
        
        detected = []
        
        # Analyze outbound traffic per source
        source_bytes: Dict[str, int] = defaultdict(int)
        
        for conv_key, conv in self.conversations.items():
            src = conv.initiator_ip
            # Count bytes from this source
            source_bytes[src] += conv.total_bytes
        
        # High data volume = possible exfiltration
        for src_ip, bytes_total in source_bytes.items():
            if bytes_total > 500_000_000:  # > 500MB outbound
                chain = AttackChain(
                    chain_id=f"exfil_{src_ip}",
                    type=AttackChainType.DATA_EXFILTRATION,
                    hop_sequence=[src_ip, "external"],
                    confidence=0.80
                )
                
                chain.indicators = [
                    f"Source {src_ip} transferred {bytes_total / 1_000_000:.0f} MB",
                    "Indicates possible data exfiltration"
                ]
                
                detected.append(chain)
                logger.error(f"💾 EXFILTRATION detected: {src_ip} transferred {bytes_total / 1_000_000:.0f} MB")
        
        return detected
    
    def analyze_dns_flow(self, flow: Dict):
        """Analyze DNS queries for lateral movement planning"""
        
        src_ip = flow.get('src_ip')
        dst_port = flow.get('dst_port', 0)
        
        # Check if DNS (port 53)
        if dst_port == 53 and src_ip:
            domain = flow.get('domain', 'unknown')
            self.dns_queries[src_ip].append(domain)
            
            # Log suspicious DNS queries
            if any(x in domain.lower() for x in ['admin', 'sql', 'database', 'server']):
                logger.info(f"🔎 Suspicious DNS query: {src_ip} -> {domain}")
    
    def cleanup_old_conversations(self) -> int:
        """Remove timed-out conversations"""
        now = datetime.now()
        to_remove = []
        
        for key, conv in self.conversations.items():
            if now - conv.last_activity > self.conversation_timeout:
                to_remove.append(key)
        
        for key in to_remove:
            del self.conversations[key]
        
        if to_remove:
            logger.debug(f"🗑️  Cleaned up {len(to_remove)} old conversations")
        
        return len(to_remove)
    
    def analyze_all(self) -> Dict:
        """Run all detection algorithms"""
        
        # Cleanup old conversations
        self.cleanup_old_conversations()
        
        # Run detection
        lateral = self.detect_lateral_movement()
        recon = self.detect_reconnaissance()
        exfil = self.detect_data_exfiltration()
        
        all_chains = lateral + recon + exfil
        self.detected_chains = all_chains
        
        logger.info(f"📊 Analysis complete: {len(lateral)} lateral, "
                   f"{len(recon)} recon, {len(exfil)} exfil")
        
        return {
            "total_conversations": len(self.conversations),
            "detected_chains": len(all_chains),
            "lateral_movement": len(lateral),
            "reconnaissance": len(recon),
            "data_exfiltration": len(exfil),
            "chains": [c.to_dict() for c in all_chains]
        }
    
    def get_statistics(self) -> Dict:
        """Get analyzer statistics"""
        
        avg_suspicious = 0
        if self.conversations:
            avg_suspicious = sum(c.suspicious_score for c in self.conversations.values()) \
                           / len(self.conversations)
        
        return {
            "active_conversations": len(self.conversations),
            "detected_chains": len(self.detected_chains),
            "average_suspicious_score": round(avg_suspicious, 2),
            "total_flows_analyzed": sum(c.flow_count for c in self.conversations.values())
        }


# Global instance
_analyzer = None

def get_east_west_analyzer() -> EastWestTrafficAnalyzer:
    """Get or create global analyzer"""
    global _analyzer
    if _analyzer is None:
        _analyzer = EastWestTrafficAnalyzer()
    return _analyzer


if __name__ == '__main__':
    # Test analyzer
    analyzer = EastWestTrafficAnalyzer()
    
    # Simulate flows
    flows = [
        {"src_ip": "192.168.1.100", "dst_ip": "192.168.1.50", "dst_port": 22, "protocol": "tcp", "bytes_total": 5000},
        {"src_ip": "192.168.1.100", "dst_ip": "192.168.1.51", "dst_port": 22, "protocol": "tcp", "bytes_total": 4000},
        {"src_ip": "192.168.1.100", "dst_ip": "192.168.1.52", "dst_port": 22, "protocol": "tcp", "bytes_total": 3000},
        {"src_ip": "192.168.1.100", "dst_ip": "192.168.1.200", "dst_port": 3306, "protocol": "tcp", "bytes_total": 500_000_000},
    ]
    
    for flow in flows:
        analyzer.track_flow(flow)
    
    # Run analysis
    results = analyzer.analyze_all()
    print(json.dumps(results, indent=2, default=str))
