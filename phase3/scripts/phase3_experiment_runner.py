#!/usr/bin/env python3
import os
import sys
import time
import json
import uuid
import subprocess
import argparse
from datetime import datetime, timezone

def run_cmd(cmd, dry_run=False):
    print(f"    [CMD] {cmd}")
    if not dry_run:
        subprocess.run(cmd, shell=True)

def get_git_commit():
    try:
        return subprocess.check_output(["git", "rev-parse", "HEAD"]).decode().strip()
    except:
        return "unknown"

def main():
    parser = argparse.ArgumentParser(description="Phase 3 Experiment Runner")
    parser.add_argument("--experiment", required=True, choices=["idle", "iperf", "http", "fixed-syn", "random-syn", "udp", "port-scan"], help="Experiment to run")
    parser.add_argument("--dry-run", action="store_true", help="Print commands without executing")
    parser.add_argument("--no-enforcement", action="store_true", default=True, help="Disable ONOS enforcement (Default: True)")
    parser.add_argument("--duration", type=int, default=60, help="Duration of the experiment in seconds (default: 60)")
    parser.add_argument("--rate", type=int, default=0, help="Controlled rate in packets per second (0 = flood, default: 0)")
    parser.add_argument("--target-ip", default="10.0.0.2", help="Target IP for attacks/baselines")
    parser.add_argument("--source-host", default="h1", help="Mininet source host name")
    parser.add_argument("--target-host", default="h2", help="Mininet target host name")
    parser.add_argument("--capture-interface", default="mirror0", help="Capture interface")
    
    args = parser.parse_args()

    experiment_id = str(uuid.uuid4())
    start_time = datetime.now(timezone.utc).isoformat()
    
    # 1. Print Pre-Execution Summary
    print("\n============================================================")
    print(f"EXPERIMENT TYPE     : {args.experiment}")
    print(f"TARGET              : {args.target_ip} ({args.target_host})")
    print(f"SOURCE              : {args.source_host}")
    print(f"DURATION            : {args.duration}s")
    print(f"RATE LIMIT          : {args.rate if args.rate > 0 else 'UNLIMITED (--flood)'}")
    print(f"CAPTURE INTERFACE   : {args.capture_interface}")
    print(f"OUTPUT DIRECTORY    : /home/mahanth-s/sdnproject/phase3/results")
    print(f"ENFORCEMENT STATUS  : {'DISABLED' if args.no_enforcement else 'ENABLED'}")
    print("============================================================\n")

    print("ONOS ENFORCEMENT: DISABLED\n")

    if not args.dry_run:
        time.sleep(2) # Give user a moment to read
        
    # Get PID of source mininet host
    src_pid = None
    if not args.dry_run:
        try:
            out = subprocess.check_output(f"ps ax | grep 'mininet:{args.source_host}$' | grep -v grep | awk '{{print $1}}'", shell=True)
            src_pid = out.decode().strip()
            if not src_pid:
                print(f"[-] ERROR: Could not find PID for mininet host {args.source_host}")
                sys.exit(1)
            
            # Attach mininet PID to ip netns for passwordless sudo exec
            subprocess.run(f"sudo -n ip netns attach {args.source_host} {src_pid}", shell=True)
        except Exception as e:
            print(f"❌ Error getting mininet PID: {e}")
            sys.exit(1)

    generator_command = ""
    traffic_generator = ""
    
    # Determine command based on experiment
    if args.experiment == "idle":
        traffic_generator = "sleep"
        generator_command = f"sudo -n ip netns exec {args.source_host} sleep {args.duration}"
        
    elif args.experiment == "iperf":
        traffic_generator = "iperf3"
        # Start iperf3 server on target host first
        try:
            out2 = subprocess.check_output(f"ps ax | grep 'mininet:{args.target_host}$' | grep -v grep | awk '{{print $1}}'", shell=True)
            dst_pid = out2.decode().strip()
            if dst_pid:
                subprocess.run(f"sudo -n ip netns attach {args.target_host} {dst_pid}", shell=True)
                subprocess.run(f"sudo -n ip netns exec {args.target_host} iperf3 -s -D", shell=True)
        except Exception:
            pass
        generator_command = f"sudo -n ip netns exec {args.source_host} iperf3 -c {args.target_ip} -t {args.duration}"
        
    elif args.experiment == "http":
        traffic_generator = "curl/bash"
        generator_command = f"sudo -n ip netns exec {args.source_host} timeout {args.duration} bash -c 'while true; do curl -s http://{args.target_ip} > /dev/null; sleep 0.1; done'"
        
    elif args.experiment == "fixed-syn":
        traffic_generator = "hping3"
        rate_arg = f"-i u{int(1000000/args.rate)}" if args.rate > 0 else "--flood"
        generator_command = f"sudo -n ip netns exec {args.source_host} hping3 -S -p 80 {rate_arg} {args.target_ip} & sleep {args.duration}; sudo -n ip netns exec {args.source_host} pkill hping3"
        
    elif args.experiment == "random-syn":
        traffic_generator = "hping3"
        rate_arg = f"-i u{int(1000000/args.rate)}" if args.rate > 0 else "--flood"
        generator_command = f"sudo -n ip netns exec {args.source_host} hping3 -S -p 80 {rate_arg} --rand-source {args.target_ip} & sleep {args.duration}; sudo -n ip netns exec {args.source_host} pkill hping3"
        
    elif args.experiment == "udp":
        traffic_generator = "hping3"
        rate_arg = f"-i u{int(1000000/args.rate)}" if args.rate > 0 else "--flood"
        generator_command = f"sudo -n ip netns exec {args.source_host} hping3 --udp -p 53 {rate_arg} {args.target_ip} & sleep {args.duration}; sudo -n ip netns exec {args.source_host} pkill hping3"
        
    elif args.experiment == "port-scan":
        traffic_generator = "nmap"
        generator_command = f"sudo -n ip netns exec {args.source_host} nmap -p 1-65535 -T4 -A -v {args.target_ip} > /dev/null"

    # Execute Traffic
    print(f"🚀 Starting Traffic Generation for {args.experiment}...")
    run_cmd(generator_command, dry_run=args.dry_run)
    print("✅ Traffic Generation Complete.\n")

    end_time = datetime.now(timezone.utc).isoformat()

    # Generate Metadata JSON
    metadata = {
        "experiment_id": experiment_id,
        "experiment_type": args.experiment,
        "start_time": start_time,
        "end_time": end_time,
        "duration": args.duration,
        "git_commit": get_git_commit(),
        "telemetry_service_build_version": "1.0-SNAPSHOT",
        "volumetric_component_version": "1.0.0",
        "capture_interface": args.capture_interface,
        "target_ip": args.target_ip,
        "target_port": "80/53/all",
        "traffic_generator": traffic_generator,
        "generator_command": generator_command,
        "observation_mode": "LIVE_CAPTURE",
        "enforcement_enabled": not args.no_enforcement,
        "queue_capacity": 4096,
        "source_ip_capacity": 1000,
        "destination_port_capacity": 100
    }

    metadata_path = f"/home/mahanth-s/sdnproject/phase3/results/metadata_{args.experiment}_{experiment_id}.json"
    
    if not args.dry_run:
        with open(metadata_path, "w") as f:
            json.dump(metadata, f, indent=2)
        print(f"📁 Metadata saved to {metadata_path}")
    else:
        print("📁 [DRY RUN] Metadata would be saved.")
        print(json.dumps(metadata, indent=2))

if __name__ == "__main__":
    main()
