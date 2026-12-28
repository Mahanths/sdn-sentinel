import collections
import math

class PacketRecord:
    __slots__ = [
        'timestamp', 'src_ip', 'dst_ip', 'protocol', 'src_port', 'dst_port',
        'packet_length', 'ip_header_length', 'transport_header_length',
        'tcp_flags', 'tcp_window', 'ttl'
    ]
    def __init__(self, timestamp, src_ip, dst_ip, protocol, src_port, dst_port,
                 packet_length, ip_header_length, transport_header_length,
                 tcp_flags, tcp_window, ttl):
        self.timestamp = timestamp
        self.src_ip = src_ip
        self.dst_ip = dst_ip
        self.protocol = protocol
        self.src_port = src_port
        self.dst_port = dst_port
        self.packet_length = packet_length
        self.ip_header_length = ip_header_length
        self.transport_header_length = transport_header_length
        self.tcp_flags = tcp_flags
        self.tcp_window = tcp_window
        self.ttl = ttl

class UnifiedFeatureExtractor:
    def __init__(self, window_duration=1.0, flow_timeout=120.0):
        self.window_duration = window_duration
        self.flow_timeout = flow_timeout
        self.flow_table = {}
        self.dest_window = {}
        self.last_global_ts = 0.0
        
    def _generate_flow_key(self, pkt):
        forward_key = f"{pkt.src_ip}:{pkt.src_port}-{pkt.dst_ip}:{pkt.dst_port}-{pkt.protocol}"
        backward_key = f"{pkt.dst_ip}:{pkt.dst_port}-{pkt.src_ip}:{pkt.src_port}-{pkt.protocol}"
        if backward_key in self.flow_table:
            return backward_key
        return forward_key
            
    def _cleanup_state(self, current_ts):
        expired_flows = []
        for fkey, state in self.flow_table.items():
            if current_ts - state['last_ts'] > self.flow_timeout:
                expired_flows.append(fkey)
        for fkey in expired_flows:
            del self.flow_table[fkey]
            
        cutoff_time = current_ts - self.window_duration
        empty_dsts = []
        for dst, dq in self.dest_window.items():
            while dq and dq[0]['ts'] < cutoff_time:
                dq.popleft()
            if not dq:
                empty_dsts.append(dst)
        for dst in empty_dsts:
            del self.dest_window[dst]
            
    def observe_packet(self, pkt: PacketRecord):
        if pkt.timestamp < self.last_global_ts:
            raise ValueError(f"Strict Causality Violation: Out of order packet detected (t={pkt.timestamp} < last={self.last_global_ts}). Packets MUST be submitted chronologically.")
        self.last_global_ts = pkt.timestamp
        
        self._cleanup_state(pkt.timestamp)
        
        flow_key = self._generate_flow_key(pkt)
        expected_fwd_key = f"{pkt.src_ip}:{pkt.src_port}-{pkt.dst_ip}:{pkt.dst_port}-{pkt.protocol}"
        is_fwd = (flow_key == expected_fwd_key)
        
        if pkt.dst_ip not in self.dest_window:
            self.dest_window[pkt.dst_ip] = collections.deque()
            
        dq = self.dest_window[pkt.dst_ip]
        dq.append({
            'ts': pkt.timestamp,
            'src_ip': pkt.src_ip,
            'src_port': pkt.src_port,
            'dst_port': pkt.dst_port,
            'proto': pkt.protocol,
            'packet_length': pkt.packet_length,
            'is_syn': 1 if (pkt.protocol == 6 and (pkt.tcp_flags & 0x02) and not (pkt.tcp_flags & 0x10)) else 0,
            'is_ack': 1 if (pkt.protocol == 6 and (pkt.tcp_flags & 0x10)) else 0,
            'is_rst': 1 if (pkt.protocol == 6 and (pkt.tcp_flags & 0x04)) else 0,
            'flow_key': flow_key
        })
        
        cutoff_time = pkt.timestamp - self.window_duration
        while dq and dq[0]['ts'] < cutoff_time:
            dq.popleft()
            
        w_packets = len(dq)
        w_bytes = 0
        w_src_ips = set()
        w_src_ports = set()
        w_dst_ports = set()
        w_flows = collections.Counter()
        
        w_syn_count = 0
        w_ack_count = 0
        w_rst_count = 0
        w_udp_count = 0
        w_icmp_count = 0
        src_ip_counter = collections.Counter()
        
        for w_pkt in dq:
            w_bytes += w_pkt['packet_length']
            w_src_ips.add(w_pkt['src_ip'])
            w_src_ports.add(w_pkt['src_port'])
            w_dst_ports.add(w_pkt['dst_port'])
            w_flows[w_pkt['flow_key']] += 1
            src_ip_counter[w_pkt['src_ip']] += 1
            
            if w_pkt['is_syn']: w_syn_count += 1
            if w_pkt['is_ack']: w_ack_count += 1
            if w_pkt['is_rst']: w_rst_count += 1
            if w_pkt['proto'] == 17: w_udp_count += 1
            if w_pkt['proto'] == 1: w_icmp_count += 1
            
        w_active_flows = len(w_flows)
        
        w_new_flows = 0
        for fkey in w_flows.keys():
            if fkey not in self.flow_table:
                w_new_flows += 1
            else:
                if cutoff_time <= self.flow_table[fkey]['start_ts'] <= pkt.timestamp:
                    w_new_flows += 1
                    
        w_1pkt_flows = sum(1 for count in w_flows.values() if count == 1)
                
        entropy = 0.0
        for count in src_ip_counter.values():
            p = count / w_packets
            entropy -= p * math.log2(p)
            
        w_1pkt_ratio = (w_1pkt_flows / w_active_flows) if w_active_flows > 0 else 0.0
        w_syn_ratio = (w_syn_count / w_packets) if w_packets > 0 else 0.0
        w_flow_density = (w_packets / w_active_flows) if w_active_flows > 0 else 0.0
        w_icmp_ratio = (w_icmp_count / w_packets) if w_packets > 0 else 0.0
        
        if flow_key not in self.flow_table:
            self.flow_table[flow_key] = {
                "initiator_ip": pkt.src_ip,
                "initiator_port": pkt.src_port,
                "responder_ip": pkt.dst_ip,
                "responder_port": pkt.dst_port,
                "initial_dst_port": pkt.dst_port,
                "start_ts": pkt.timestamp,
                "last_ts": pkt.timestamp,
                "pkt_count": 0,
                "fwd_count": 0,
                "bwd_count": 0,
                "bytes": 0,
                "min_len": pkt.packet_length,
                "max_len": pkt.packet_length,
                "sum_len": 0,
                "sum_len_sq": 0,
                "iats": [],
                "fwd_psh": 0,
                "bwd_psh": 0
            }
            
        ft = self.flow_table[flow_key]
        if ft["pkt_count"] > 0:
            ft["iats"].append(pkt.timestamp - ft["last_ts"])
            
        ft["pkt_count"] += 1
        ft["last_ts"] = pkt.timestamp
        ft["bytes"] += pkt.packet_length
        ft["min_len"] = min(ft["min_len"], pkt.packet_length)
        ft["max_len"] = max(ft["max_len"], pkt.packet_length)
        ft["sum_len"] += pkt.packet_length
        ft["sum_len_sq"] += pkt.packet_length * pkt.packet_length
        
        is_psh = bool(pkt.tcp_flags & 0x08)
        if is_fwd:
            ft["fwd_count"] += 1
            if is_psh: ft["fwd_psh"] += 1
        else:
            ft["bwd_count"] += 1
            if is_psh: ft["bwd_psh"] += 1
            
        is_syn = 1 if (pkt.protocol == 6 and (pkt.tcp_flags & 0x02) and not (pkt.tcp_flags & 0x10)) else 0
        is_ack = 1 if (pkt.protocol == 6 and (pkt.tcp_flags & 0x10)) else 0
        is_rst = 1 if (pkt.protocol == 6 and (pkt.tcp_flags & 0x04)) else 0
        is_psh_val = 1 if (pkt.protocol == 6 and (pkt.tcp_flags & 0x08)) else 0
        
        dur = ft["last_ts"] - ft["start_ts"]
        mean_len = ft["sum_len"] / ft["pkt_count"]
        if ft["pkt_count"] > 1:
            var_len = max(0.0, float((ft["sum_len_sq"] / ft["pkt_count"]) - (mean_len * mean_len)))
            mean_iat = float(sum(ft["iats"]) / len(ft["iats"]))
            max_iat = float(max(ft["iats"]))
            min_iat = float(min(ft["iats"]))
        else:
            var_len = 0.0
            mean_iat = 0.0
            max_iat = 0.0
            min_iat = 0.0
            
        features = [
            float(pkt.packet_length), float(pkt.ip_header_length), float(pkt.transport_header_length), float(pkt.protocol),
            float(is_syn), float(is_ack), float(is_rst), float(is_psh_val),
            float(pkt.tcp_window), float(pkt.ttl),
            float(ft["pkt_count"]), float(dur), float(ft["fwd_count"]), float(ft["bwd_count"]),
            float(ft["bytes"]), float(ft["min_len"]), float(ft["max_len"]), float(mean_len),
            float(var_len), float(mean_iat), float(max_iat), float(min_iat),
            float(ft["fwd_psh"]), float(ft["bwd_psh"]),
            float(w_packets / self.window_duration), float(w_bytes / self.window_duration),
            float(len(w_src_ips)), float(len(w_src_ports)), float(w_new_flows / self.window_duration),
            float(w_1pkt_ratio), float(w_syn_count / self.window_duration), float(w_syn_ratio),
            float(w_ack_count / self.window_duration), float(w_rst_count / self.window_duration),
            float(w_udp_count / self.window_duration), float(w_icmp_count / self.window_duration),
            float(len(w_dst_ports)), float(entropy), float(w_flow_density), float(w_icmp_ratio)
        ]
        
        for i in range(len(features)):
            if math.isnan(features[i]) or math.isinf(features[i]):
                features[i] = 0.0
                
        meta = {
            'timestamp': pkt.timestamp, 'src_ip': pkt.src_ip, 'dst_ip': pkt.dst_ip,
            'src_port': pkt.src_port, 'dst_port': pkt.dst_port, 'protocol': pkt.protocol,
            'flow_id': flow_key, 'packet_count': ft["pkt_count"],
            'initiator_ip': ft["initiator_ip"], 'initiator_port': ft["initiator_port"],
            'responder_ip': ft["responder_ip"], 'responder_port': ft["responder_port"],
            'initial_dst_port': ft["initial_dst_port"]
        }
        
        return features, meta
