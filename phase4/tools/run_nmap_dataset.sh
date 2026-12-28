#!/bin/bash
# Formal Nmap Dataset Generator for Phase 4H-2A
# Creates distinct PCAPs for each attack family

OUT_DIR="/home/mahanth-s/attack_pcapfiles/nmap"
MANIFEST="$OUT_DIR/nmap_manifest.csv"

mkdir -p "$OUT_DIR"

if [ ! -f "$MANIFEST" ]; then
    echo "capture_id,attack_family,nmap_command,target,interface,start_time,end_time,pcap_path,packet_count" > "$MANIFEST"
fi

INTERFACE=${1:-"any"}

TARGETS=("10.10.10.103" "scanme.nmap.org" "8.8.8.8")
SUBNET="10.10.10.0/24"

echo "=== Phase 4H Automated Nmap Dataset Collection ==="
echo "Interface: $INTERFACE"
echo "Output Directory: $OUT_DIR"

run_scan() {
    local family=$1
    local scenario_dir=$2
    local pcap_name=$3
    local cmd=$4
    local current_target=$5
    
    echo "--------------------------------------------------------"
    echo "[*] Starting scenario: $family on $current_target"
    
    local full_dir="$OUT_DIR/$scenario_dir"
    mkdir -p "$full_dir"
    local pcap_path="$full_dir/${pcap_name}_${current_target//./_}.pcap"
    
    echo "[*] Starting tcpdump on $INTERFACE -> $pcap_path"
    
    local tmp_pcap="/tmp/${pcap_name}_${current_target//./_}.pcap"
    
    tcpdump -i "$INTERFACE" -w "$tmp_pcap" -Z root -U 2>/dev/null &
    local TCPDUMP_PID=$!
    
    sleep 2
    local start_time=$(date -u +"%Y-%m-%dT%H:%M:%SZ")
    
    echo "[*] Executing: $cmd"
    eval "$cmd"
    
    local end_time=$(date -u +"%Y-%m-%dT%H:%M:%SZ")
    sleep 2
    
    kill -SIGINT "$TCPDUMP_PID" 2>/dev/null
    wait "$TCPDUMP_PID" 2>/dev/null
    sleep 1
    
    mv "$tmp_pcap" "$pcap_path" 2>/dev/null
    
    local pkt_count=0
    if [ -f "$pcap_path" ]; then
        pkt_count=$(tcpdump -r "$pcap_path" -nn 2>/dev/null | wc -l)
    fi
    
    echo "[*] Captured $pkt_count packets."
    
    local cap_id=$(uuidgen)
    echo "$cap_id,$family,\"$cmd\",$current_target,$INTERFACE,$start_time,$end_time,$pcap_path,$pkt_count" >> "$MANIFEST"
}

for TGT in "${TARGETS[@]}"; do
    echo "=== Processing Target: $TGT ==="
    run_scan "TCP_SYN" "tcp_syn" "nmap_sS" "nmap -sS -T4 -F $TGT" "$TGT"
    run_scan "TCP_CONNECT" "tcp_connect" "nmap_sT" "nmap -sT -T4 -F $TGT" "$TGT"
    run_scan "UDP" "udp" "nmap_sU" "nmap -sU -T4 --top-ports 20 $TGT" "$TGT"
    run_scan "FIN" "fin" "nmap_fin" "nmap -sF -T4 -F $TGT" "$TGT"
    run_scan "NULL" "null" "nmap_null" "nmap -sN -T4 -F $TGT" "$TGT"
    run_scan "XMAS" "xmas" "nmap_xmas" "nmap -sX -T4 -F $TGT" "$TGT"
    run_scan "ACK" "ack" "nmap_ack" "nmap -sA -T4 -F $TGT" "$TGT"
    run_scan "WINDOW" "window" "nmap_window" "nmap -sW -T4 -F $TGT" "$TGT"
    run_scan "MAIMON" "maimon" "nmap_maimon" "nmap -sM -T4 -F $TGT" "$TGT"
    run_scan "TCP_SYN_FAST" "tcp_syn_fast" "nmap_sS_T5" "nmap -sS -T5 -F $TGT" "$TGT"
    run_scan "TCP_SYN_SLOW" "tcp_syn_slow" "nmap_sS_T3" "nmap -sS -T3 -F $TGT" "$TGT"
    run_scan "SERVICE_DETECT" "service_detection" "nmap_sV" "nmap -sV -T4 --top-ports 20 $TGT" "$TGT"
    run_scan "OS_DETECT" "os_detection" "nmap_O" "nmap -O -T4 --osscan-limit --max-os-tries 1 $TGT" "$TGT"
done

# Host discovery is subnet-wide
run_scan "HOST_DISCOVERY" "host_discovery" "nmap_host_discovery" "nmap -sn $SUBNET" "$SUBNET"

echo "========================================================"
echo "[SUCCESS] All Nmap scenarios completed."
