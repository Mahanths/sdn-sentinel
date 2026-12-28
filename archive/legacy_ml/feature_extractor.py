import math

class FeatureExtractor:
    FEATURE_SCHEMA = [
        "Fwd Packet Length Mean",
        "Bwd IAT Std",
        "Flow Bytes/s",
        "Pkt Len Min",
        "Pkt Len Var",
        "Fwd Seg Size Avg",
        "Fwd IAT Total",
        "Fwd Seg Size Min",
        "Fwd IAT Mean",
        "Fwd Packet Length Max",
        "Fwd Packet Length Std",
        "Subflow Fwd Packets",
        "Pkt Len Max",
        "Fwd IAT Min",
        "Pkt Size Avg",
        "Subflow Bwd Bytes",
        "Fwd IAT Max",
        "Flow Pkts/s",
        "Bwd IAT Max",
        "Packet Length Mean",
        "Flow IAT Std",
        "Bwd IAT Tot",
        "Flow IAT Mean",
        "Bwd Pkts/s",
        "Init Bwd Win Byts",
        "Bwd Packet Length Mean",
        "Fwd Packets/s",
        "Bwd IAT Min",
        "Init Fwd Win Byts",
        "Packet Length Std",
        "Bwd Packet Length Std",
        "Subflow Fwd Bytes",
        "Fwd IAT Std",
        "Fwd Header Len",
        "Bwd IAT Mean",
        "TotLen Bwd Pkts",
        "Bwd Seg Size Avg",
        "Fwd Packet Length Min",
        "Bwd Pkt Len Max",
        "Bwd Packet Length Min"
    ]

    def __init__(self, flow_id, source_mac, destination_mac, start_time_ms):
        self.flow_id = flow_id
        self.source_mac = source_mac
        self.destination_mac = destination_mac
        self.flow_start_time_ms = start_time_ms
        self.last_packet_time_ms = start_time_ms
        
        self.fwd_packet_count = 0
        self.bwd_packet_count = 0
        self.fwd_total_bytes = 0
        self.bwd_total_bytes = 0
        
        self.fwd_header_len = 0
        self.bwd_header_len = 0
        
        self.fwd_psh_flags = 0
        self.bwd_psh_flags = 0
        self.fwd_urg_flags = 0
        self.bwd_urg_flags = 0
        
        self.init_fwd_win_byts = -1
        self.init_bwd_win_byts = -1
        self.fwd_seg_size_min = 2147483647
        
        self.fwd_pkt_len_mean = 0.0
        self.fwd_pkt_len_m2 = 0.0
        self.fwd_pkt_len_min = 2147483647
        self.fwd_pkt_len_max = -2147483648
        
        self.bwd_pkt_len_mean = 0.0
        self.bwd_pkt_len_m2 = 0.0
        self.bwd_pkt_len_min = 2147483647
        self.bwd_pkt_len_max = -2147483648
        
        self.flow_pkt_len_mean = 0.0
        self.flow_pkt_len_m2 = 0.0
        self.flow_pkt_len_min = 2147483647
        self.flow_pkt_len_max = -2147483648
        
        self.flow_iat_mean = 0.0
        self.flow_iat_m2 = 0.0
        self.flow_iat_min = 9223372036854775807
        self.flow_iat_max = -9223372036854775808
        
        self.fwd_iat_mean = 0.0
        self.fwd_iat_m2 = 0.0
        self.fwd_iat_min = 9223372036854775807
        self.fwd_iat_max = -9223372036854775808
        self.last_fwd_packet_time_ms = -1
        
        self.bwd_iat_mean = 0.0
        self.bwd_iat_m2 = 0.0
        self.bwd_iat_min = 9223372036854775807
        self.bwd_iat_max = -9223372036854775808
        self.last_bwd_packet_time_ms = -1
        
        self.fwd_iat_total = 0
        self.bwd_iat_total = 0

    def record_packet(self, is_forward, packet_size_bytes, arrival_time_ms, header_len, has_psh, has_urg, tcp_window_size):
        if self.fwd_packet_count + self.bwd_packet_count > 0:
            iat = arrival_time_ms - self.last_packet_time_ms
            if iat < 0: iat = 0
            
            self.flow_iat_min = min(self.flow_iat_min, iat)
            self.flow_iat_max = max(self.flow_iat_max, iat)
            
            total_pkts = self.fwd_packet_count + self.bwd_packet_count + 1
            delta = float(iat) - self.flow_iat_mean
            self.flow_iat_mean += delta / float(total_pkts - 1)
            delta2 = float(iat) - self.flow_iat_mean
            self.flow_iat_m2 += delta * delta2
            
        self.flow_pkt_len_min = min(self.flow_pkt_len_min, packet_size_bytes)
        self.flow_pkt_len_max = max(self.flow_pkt_len_max, packet_size_bytes)
        
        total_pkts_flow = self.fwd_packet_count + self.bwd_packet_count + 2
        if self.fwd_packet_count == 0 and self.bwd_packet_count == 0:
            flow_delta0 = float(packet_size_bytes) - self.flow_pkt_len_mean
            self.flow_pkt_len_mean += flow_delta0 / 1.0
            flow_delta2_0 = float(packet_size_bytes) - self.flow_pkt_len_mean
            self.flow_pkt_len_m2 += flow_delta0 * flow_delta2_0
            total_pkts_flow = 2
            
        flow_delta = float(packet_size_bytes) - self.flow_pkt_len_mean
        self.flow_pkt_len_mean += flow_delta / float(total_pkts_flow)
        flow_delta2 = float(packet_size_bytes) - self.flow_pkt_len_mean
        self.flow_pkt_len_m2 += flow_delta * flow_delta2
        
        if self.fwd_packet_count == 0 and self.bwd_packet_count == 0:
            if is_forward:
                if has_psh: self.fwd_psh_flags += 1
                if has_urg: self.fwd_urg_flags += 1
            else:
                if has_psh: self.bwd_psh_flags += 1
                if has_urg: self.bwd_urg_flags += 1
                
        if is_forward:
            if self.last_fwd_packet_time_ms != -1:
                fwd_iat = arrival_time_ms - self.last_fwd_packet_time_ms
                if fwd_iat < 0: fwd_iat = 0
                self.fwd_iat_total += fwd_iat
                self.fwd_iat_min = min(self.fwd_iat_min, fwd_iat)
                self.fwd_iat_max = max(self.fwd_iat_max, fwd_iat)
                
                delta = float(fwd_iat) - self.fwd_iat_mean
                self.fwd_iat_mean += delta / float(self.fwd_packet_count)
                delta2 = float(fwd_iat) - self.fwd_iat_mean
                self.fwd_iat_m2 += delta * delta2
            self.last_fwd_packet_time_ms = arrival_time_ms
            
            self.fwd_packet_count += 1
            self.fwd_total_bytes += packet_size_bytes
            self.fwd_header_len += header_len
            
            self.fwd_pkt_len_min = min(self.fwd_pkt_len_min, packet_size_bytes)
            self.fwd_pkt_len_max = max(self.fwd_pkt_len_max, packet_size_bytes)
            
            delta = float(packet_size_bytes) - self.fwd_pkt_len_mean
            self.fwd_pkt_len_mean += delta / float(self.fwd_packet_count)
            delta2 = float(packet_size_bytes) - self.fwd_pkt_len_mean
            self.fwd_pkt_len_m2 += delta * delta2
            
            self.fwd_seg_size_min = min(self.fwd_seg_size_min, header_len)
            if self.fwd_packet_count == 1:
                self.init_fwd_win_byts = tcp_window_size
        else:
            if self.last_bwd_packet_time_ms != -1:
                bwd_iat = arrival_time_ms - self.last_bwd_packet_time_ms
                if bwd_iat < 0: bwd_iat = 0
                self.bwd_iat_total += bwd_iat
                self.bwd_iat_min = min(self.bwd_iat_min, bwd_iat)
                self.bwd_iat_max = max(self.bwd_iat_max, bwd_iat)
                
                delta = float(bwd_iat) - self.bwd_iat_mean
                self.bwd_iat_mean += delta / float(self.bwd_packet_count)
                delta2 = float(bwd_iat) - self.bwd_iat_mean
                self.bwd_iat_m2 += delta * delta2
            self.last_bwd_packet_time_ms = arrival_time_ms
            
            self.bwd_packet_count += 1
            self.bwd_total_bytes += packet_size_bytes
            self.bwd_header_len += header_len
            
            self.bwd_pkt_len_min = min(self.bwd_pkt_len_min, packet_size_bytes)
            self.bwd_pkt_len_max = max(self.bwd_pkt_len_max, packet_size_bytes)
            
            delta = float(packet_size_bytes) - self.bwd_pkt_len_mean
            self.bwd_pkt_len_mean += delta / float(self.bwd_packet_count)
            delta2 = float(packet_size_bytes) - self.bwd_pkt_len_mean
            self.bwd_pkt_len_m2 += delta * delta2
            
            if self.bwd_packet_count == 1:
                self.init_bwd_win_byts = tcp_window_size
                
        self.last_packet_time_ms = arrival_time_ms

    def get_flow_duration_ms(self): return self.last_packet_time_ms - self.flow_start_time_ms

    def get_fwd_pkt_len_mean(self): return self.fwd_pkt_len_mean if self.fwd_packet_count > 0 else 0.0
    def get_fwd_pkt_len_std(self): return math.sqrt(self.fwd_pkt_len_m2 / (self.fwd_packet_count - 1)) if self.fwd_packet_count > 1 else 0.0
    def get_fwd_pkt_len_min(self): return self.fwd_pkt_len_min if self.fwd_packet_count > 0 else 0
    def get_fwd_pkt_len_max(self): return self.fwd_pkt_len_max if self.fwd_packet_count > 0 else 0

    def get_bwd_pkt_len_mean(self): return self.bwd_pkt_len_mean if self.bwd_packet_count > 0 else 0.0
    def get_bwd_pkt_len_std(self): return math.sqrt(self.bwd_pkt_len_m2 / (self.bwd_packet_count - 1)) if self.bwd_packet_count > 1 else 0.0
    def get_bwd_pkt_len_min(self): return self.bwd_pkt_len_min if self.bwd_packet_count > 0 else 0
    def get_bwd_pkt_len_max(self): return self.bwd_pkt_len_max if self.bwd_packet_count > 0 else 0

    def get_flow_pkt_len_mean(self): return self.flow_pkt_len_mean if (self.fwd_packet_count + self.bwd_packet_count) > 0 else 0.0
    def get_flow_pkt_len_std(self):
        n = self.fwd_packet_count + self.bwd_packet_count + 1
        return math.sqrt(self.flow_pkt_len_m2 / (n - 1)) if n > 1 else 0.0
    def get_flow_pkt_len_min(self): return self.flow_pkt_len_min if (self.fwd_packet_count + self.bwd_packet_count) > 0 else 0
    def get_flow_pkt_len_max(self): return self.flow_pkt_len_max if (self.fwd_packet_count + self.bwd_packet_count) > 0 else 0

    def get_flow_iat_mean(self): return self.flow_iat_mean if (self.fwd_packet_count + self.bwd_packet_count) > 1 else 0.0
    def get_flow_iat_std(self): return math.sqrt(self.flow_iat_m2 / (self.fwd_packet_count + self.bwd_packet_count - 2)) if (self.fwd_packet_count + self.bwd_packet_count) > 2 else 0.0
    def get_flow_iat_min(self): return self.flow_iat_min if (self.fwd_packet_count + self.bwd_packet_count) > 1 else 0
    def get_flow_iat_max(self): return self.flow_iat_max if (self.fwd_packet_count + self.bwd_packet_count) > 1 else 0
    def get_flow_iat_total(self): return self.get_flow_duration_ms()

    def get_fwd_iat_mean(self): return self.fwd_iat_mean if self.fwd_packet_count > 1 else 0.0
    def get_fwd_iat_std(self): return math.sqrt(self.fwd_iat_m2 / (self.fwd_packet_count - 2)) if self.fwd_packet_count > 2 else 0.0
    def get_fwd_iat_min(self): return self.fwd_iat_min if self.fwd_packet_count > 1 else 0
    def get_fwd_iat_max(self): return self.fwd_iat_max if self.fwd_packet_count > 1 else 0
    def get_fwd_iat_total(self): return self.fwd_iat_total if self.fwd_packet_count > 1 else 0

    def get_bwd_iat_mean(self): return self.bwd_iat_mean if self.bwd_packet_count > 1 else 0.0
    def get_bwd_iat_std(self): return math.sqrt(self.bwd_iat_m2 / (self.bwd_packet_count - 2)) if self.bwd_packet_count > 2 else 0.0
    def get_bwd_iat_min(self): return self.bwd_iat_min if self.bwd_packet_count > 1 else 0
    def get_bwd_iat_max(self): return self.bwd_iat_max if self.bwd_packet_count > 1 else 0
    def get_bwd_iat_total(self): return self.bwd_iat_total if self.bwd_packet_count > 1 else 0

    def get_fwd_seg_size_min(self): return 0 if self.fwd_seg_size_min == 2147483647 else self.fwd_seg_size_min
    
    def get_flow_pkt_len_var(self):
        n = self.fwd_packet_count + self.bwd_packet_count + 1
        return self.flow_pkt_len_m2 / (n - 1) if n > 1 else 0.0

    def extract_all(self):
        features = {}
        duration_ms = self.get_flow_duration_ms()
        total_bytes = self.fwd_total_bytes + self.bwd_total_bytes
        total_pkts = self.fwd_packet_count + self.bwd_packet_count
        duration_sec = duration_ms / 1000.0 if duration_ms > 0 else 0.0
        
        features["Flow Duration"] = float(duration_ms) * 1000.0
        features["Tot Fwd Pkts"] = float(self.fwd_packet_count)
        features["Total Fwd Packets"] = float(self.fwd_packet_count)
        features["Subflow Fwd Packets"] = float(self.fwd_packet_count)
        
        features["Tot Bwd Pkts"] = float(self.bwd_packet_count)
        features["Total Backward Packets"] = float(self.bwd_packet_count)
        
        features["TotLen Fwd Pkts"] = float(self.fwd_total_bytes)
        features["Total Length of Fwd Packets"] = float(self.fwd_total_bytes)
        features["Subflow Fwd Bytes"] = float(self.fwd_total_bytes)
        
        features["TotLen Bwd Pkts"] = float(self.bwd_total_bytes)
        features["Total Length of Bwd Packets"] = float(self.bwd_total_bytes)
        features["Subflow Bwd Bytes"] = float(self.bwd_total_bytes)
        
        features["Fwd Pkt Len Max"] = float(self.get_fwd_pkt_len_max())
        features["Fwd Packet Length Max"] = float(self.get_fwd_pkt_len_max())
        
        features["Fwd Pkt Len Min"] = float(self.get_fwd_pkt_len_min())
        features["Fwd Packet Length Min"] = float(self.get_fwd_pkt_len_min())
        
        features["Fwd Pkt Len Mean"] = float(self.get_fwd_pkt_len_mean())
        features["Fwd Packet Length Mean"] = float(self.get_fwd_pkt_len_mean())
        features["Fwd Seg Size Avg"] = float(self.get_fwd_pkt_len_mean())
        
        features["Fwd Pkt Len Std"] = float(self.get_fwd_pkt_len_std())
        features["Fwd Packet Length Std"] = float(self.get_fwd_pkt_len_std())
        
        features["Bwd Pkt Len Max"] = float(self.get_bwd_pkt_len_max())
        features["Bwd Packet Length Max"] = float(self.get_bwd_pkt_len_max())
        
        features["Bwd Pkt Len Min"] = float(self.get_bwd_pkt_len_min())
        features["Bwd Packet Length Min"] = float(self.get_bwd_pkt_len_min())
        
        features["Bwd Pkt Len Mean"] = float(self.get_bwd_pkt_len_mean())
        features["Bwd Packet Length Mean"] = float(self.get_bwd_pkt_len_mean())
        features["Bwd Seg Size Avg"] = float(self.get_bwd_pkt_len_mean())
        
        features["Bwd Pkt Len Std"] = float(self.get_bwd_pkt_len_std())
        features["Bwd Packet Length Std"] = float(self.get_bwd_pkt_len_std())
        
        features["Flow Byts/s"] = float(total_bytes) / duration_sec if duration_sec > 0 else 0.0
        features["Flow Bytes/s"] = float(total_bytes) / duration_sec if duration_sec > 0 else 0.0
        
        features["Flow Pkts/s"] = float(total_pkts) / duration_sec if duration_sec > 0 else 0.0
        features["Flow Packets/s"] = float(total_pkts) / duration_sec if duration_sec > 0 else 0.0
        
        features["Flow IAT Mean"] = float(self.get_flow_iat_mean()) * 1000.0
        features["Flow IAT Std"] = float(self.get_flow_iat_std()) * 1000.0
        features["Flow IAT Max"] = float(self.get_flow_iat_max()) * 1000.0
        features["Flow IAT Min"] = float(self.get_flow_iat_min()) * 1000.0
        
        features["Fwd IAT Tot"] = float(self.get_fwd_iat_total()) * 1000.0
        features["Fwd IAT Total"] = float(self.get_fwd_iat_total()) * 1000.0
        
        features["Fwd IAT Mean"] = float(self.get_fwd_iat_mean()) * 1000.0
        features["Fwd IAT Std"] = float(self.get_fwd_iat_std()) * 1000.0
        features["Fwd IAT Max"] = float(self.get_fwd_iat_max()) * 1000.0
        features["Fwd IAT Min"] = float(self.get_fwd_iat_min()) * 1000.0
        
        features["Bwd IAT Tot"] = float(self.get_bwd_iat_total()) * 1000.0
        features["Bwd IAT Total"] = float(self.get_bwd_iat_total()) * 1000.0
        
        features["Bwd IAT Mean"] = float(self.get_bwd_iat_mean()) * 1000.0
        features["Bwd IAT Std"] = float(self.get_bwd_iat_std()) * 1000.0
        features["Bwd IAT Max"] = float(self.get_bwd_iat_max()) * 1000.0
        features["Bwd IAT Min"] = float(self.get_bwd_iat_min()) * 1000.0
        
        features["Fwd PSH Flags"] = float(self.fwd_psh_flags)
        features["Bwd PSH Flags"] = float(self.bwd_psh_flags)
        features["Fwd URG Flags"] = float(self.fwd_urg_flags)
        features["Bwd URG Flags"] = float(self.bwd_urg_flags)
        
        features["Fwd Header Len"] = float(self.fwd_header_len)
        features["Fwd Header Length"] = float(self.fwd_header_len)
        
        features["Bwd Header Len"] = float(self.bwd_header_len)
        features["Bwd Header Length"] = float(self.bwd_header_len)
        
        features["Fwd Pkts/s"] = float(self.fwd_packet_count) / duration_sec if duration_sec > 0 else 0.0
        features["Fwd Packets/s"] = float(self.fwd_packet_count) / duration_sec if duration_sec > 0 else 0.0
        
        features["Bwd Pkts/s"] = float(self.bwd_packet_count) / duration_sec if duration_sec > 0 else 0.0
        features["Bwd Packets/s"] = float(self.bwd_packet_count) / duration_sec if duration_sec > 0 else 0.0
        
        features["Pkt Len Min"] = float(self.get_flow_pkt_len_min())
        features["Min Packet Length"] = float(self.get_flow_pkt_len_min())
        
        features["Pkt Len Max"] = float(self.get_flow_pkt_len_max())
        features["Max Packet Length"] = float(self.get_flow_pkt_len_max())
        
        features["Pkt Len Mean"] = float(self.get_flow_pkt_len_mean())
        features["Packet Length Mean"] = float(self.get_flow_pkt_len_mean())
        features["Pkt Size Avg"] = float(self.get_flow_pkt_len_mean())
        
        features["Packet Length Std"] = float(self.get_flow_pkt_len_std())
        features["Pkt Len Std"] = float(self.get_flow_pkt_len_std())
        
        features["Pkt Len Var"] = float(self.get_flow_pkt_len_var())
        features["Packet Length Variance"] = float(self.get_flow_pkt_len_var())
        
        features["Init Fwd Win Byts"] = float(self.init_fwd_win_byts)
        features["Init_Win_bytes_forward"] = float(self.init_fwd_win_byts)
        
        features["Init Bwd Win Byts"] = float(self.init_bwd_win_byts)
        features["Init_Win_bytes_backward"] = float(self.init_bwd_win_byts)
        
        features["Fwd Seg Size Min"] = float(self.get_fwd_seg_size_min())
        features["min_seg_size_forward"] = float(self.get_fwd_seg_size_min())
        
        return features
        
    def extract_ordered(self):
        all_feats = self.extract_all()
        ordered = []
        for name in self.FEATURE_SCHEMA:
            ordered.append(all_feats.get(name, 0.0))
        return ordered

    def extract_dict_40(self):
        all_feats = self.extract_all()
        return {name: all_feats.get(name, 0.0) for name in self.FEATURE_SCHEMA}

def extract_features(flow_dict):
    packets = flow_dict.get("packets", [])
    if not packets:
        return [0.0] * 40
        
    start_time_ms = packets[0]["timestamp"]
    extractor = FeatureExtractor(flow_dict.get("flow_id", "test"), "", "", start_time_ms)
    
    for pkt in packets:
        extractor.record_packet(
            is_forward=(pkt["direction"] == "forward"),
            packet_size_bytes=pkt["length"],
            arrival_time_ms=pkt["timestamp"],
            header_len=pkt.get("headerLength", 20),
            has_psh=pkt.get("psh", False),
            has_urg=pkt.get("urg", False),
            tcp_window_size=pkt.get("tcpWindowSize", 0)
        )
        
    return extractor.extract_ordered()
