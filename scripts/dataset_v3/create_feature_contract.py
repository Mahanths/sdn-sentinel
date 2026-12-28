import json
import os

def create_feature_contract():
    contract = {
        "metadata": {
            "version": "v3.0",
            "description": "Authoritative feature schema for SDN Sentinel ML pipeline"
        },
        "labels": {
            "benign_labels": ["BENIGN", "Benign", "Normal", "Normal Traffic"],
            "attack_taxonomy": {
                "DOS": ["SYN_FLOOD", "UDP_FLOOD", "ICMP_FLOOD"],
                "DDOS": ["DDOS_SYN", "DDOS_UDP"],
                "SCAN": ["NMAP_SYN_SCAN", "NMAP_TCP_CONNECT", "NMAP_UDP_SCAN", "NMAP_ACK_SCAN", "NMAP_NULL_SCAN", "NMAP_FIN_SCAN", "NMAP_XMAS_SCAN"]
            }
        },
        "features": [
            {"index": 0, "name": "Flow Duration", "type": "numeric", "unit": "microseconds"},
            {"index": 1, "name": "Tot Fwd Pkts", "type": "numeric", "unit": "count"},
            {"index": 2, "name": "Tot Bwd Pkts", "type": "numeric", "unit": "count"},
            {"index": 3, "name": "TotLen Fwd Pkts", "type": "numeric", "unit": "bytes"},
            {"index": 4, "name": "TotLen Bwd Pkts", "type": "numeric", "unit": "bytes"},
            {"index": 5, "name": "Fwd Pkt Len Max", "type": "numeric", "unit": "bytes"},
            {"index": 6, "name": "Fwd Pkt Len Min", "type": "numeric", "unit": "bytes"},
            {"index": 7, "name": "Fwd Pkt Len Mean", "type": "numeric", "unit": "bytes"},
            {"index": 8, "name": "Fwd Pkt Len Std", "type": "numeric", "unit": "bytes"},
            {"index": 9, "name": "Bwd Pkt Len Max", "type": "numeric", "unit": "bytes"},
            {"index": 10, "name": "Bwd Pkt Len Min", "type": "numeric", "unit": "bytes"},
            {"index": 11, "name": "Bwd Pkt Len Mean", "type": "numeric", "unit": "bytes"},
            {"index": 12, "name": "Bwd Pkt Len Std", "type": "numeric", "unit": "bytes"},
            {"index": 13, "name": "Flow Byts/s", "type": "numeric", "unit": "bytes/second"},
            {"index": 14, "name": "Flow Pkts/s", "type": "numeric", "unit": "packets/second"},
            {"index": 15, "name": "Flow IAT Mean", "type": "numeric", "unit": "microseconds"},
            {"index": 16, "name": "Flow IAT Std", "type": "numeric", "unit": "microseconds"},
            {"index": 17, "name": "Flow IAT Max", "type": "numeric", "unit": "microseconds"},
            {"index": 18, "name": "Flow IAT Min", "type": "numeric", "unit": "microseconds"},
            {"index": 19, "name": "Fwd IAT Tot", "type": "numeric", "unit": "microseconds"},
            {"index": 20, "name": "Fwd IAT Mean", "type": "numeric", "unit": "microseconds"},
            {"index": 21, "name": "Fwd IAT Std", "type": "numeric", "unit": "microseconds"},
            {"index": 22, "name": "Fwd IAT Max", "type": "numeric", "unit": "microseconds"},
            {"index": 23, "name": "Fwd IAT Min", "type": "numeric", "unit": "microseconds"},
            {"index": 24, "name": "Bwd IAT Tot", "type": "numeric", "unit": "microseconds"},
            {"index": 25, "name": "Bwd IAT Mean", "type": "numeric", "unit": "microseconds"},
            {"index": 26, "name": "Bwd IAT Std", "type": "numeric", "unit": "microseconds"},
            {"index": 27, "name": "Bwd IAT Max", "type": "numeric", "unit": "microseconds"},
            {"index": 28, "name": "Bwd IAT Min", "type": "numeric", "unit": "microseconds"},
            {"index": 29, "name": "Fwd PSH Flags", "type": "numeric", "unit": "count"},
            {"index": 30, "name": "Bwd PSH Flags", "type": "numeric", "unit": "count"},
            {"index": 31, "name": "Fwd URG Flags", "type": "numeric", "unit": "count"},
            {"index": 32, "name": "Bwd URG Flags", "type": "numeric", "unit": "count"},
            {"index": 33, "name": "Fwd Header Len", "type": "numeric", "unit": "bytes"},
            {"index": 34, "name": "Bwd Header Len", "type": "numeric", "unit": "bytes"},
            {"index": 35, "name": "Fwd Pkts/s", "type": "numeric", "unit": "packets/second"},
            {"index": 36, "name": "Bwd Pkts/s", "type": "numeric", "unit": "packets/second"},
            {"index": 37, "name": "Pkt Len Min", "type": "numeric", "unit": "bytes"},
            {"index": 38, "name": "Pkt Len Max", "type": "numeric", "unit": "bytes"},
            {"index": 39, "name": "Pkt Len Mean", "type": "numeric", "unit": "bytes"}
        ],
        "attack_metadata_requirements": [
            "Capture_ID",
            "Attack_Name",
            "Attack_Family",
            "Label"
        ]
    }

    out_path = '/home/mahanth-s/sdnproject/scripts/dataset_v3/feature_contract.json'
    with open(out_path, 'w') as f:
        json.dump(contract, f, indent=4)
    print(f"Successfully generated {out_path}")

if __name__ == '__main__':
    create_feature_contract()
