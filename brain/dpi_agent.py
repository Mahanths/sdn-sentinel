#!/usr/bin/env python3
"""Standalone least-privilege DPI capture agent reading OVS mirror interface (default: mirror0).

Fixes in A1.3.1:
- Defaults to `--no-promiscuous-mode` so capture requires only CAP_NET_RAW (not CAP_NET_ADMIN).
- Drains `tcpdump` stderr on a dedicated daemon thread to prevent >64KB pipe deadlocks.
- Performs periodic maintenance via DpiPipeline (no-op checkpoint in DELETE journal mode).
"""

from __future__ import annotations

import argparse
import logging
import os
import signal
import subprocess
import sys
import threading
import time
from typing import IO, Optional

_THIS_DIR = os.path.dirname(os.path.abspath(__file__))
_ROOT_DIR = os.path.dirname(_THIS_DIR)
if _ROOT_DIR not in sys.path:
    sys.path.insert(0, _ROOT_DIR)

import dpkt
from brain.dpi_engine import DpiEventStore, DpiPipeline

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [DPI-AGENT] %(levelname)s %(message)s",
)
logger = logging.getLogger("dpi_agent")


def start_stderr_drain(stream: Optional[IO[bytes]], label: str = "tcpdump") -> Optional[threading.Thread]:
    """Continuously drain subprocess stderr on a daemon thread to avoid 64KB pipe deadlocks."""
    if stream is None:
        return None

    def _drain() -> None:
        try:
            for raw_line in iter(stream.readline, b""):
                text = raw_line.decode("utf-8", errors="replace").strip()[:300]
                if text:
                    logger.warning(f"[{label}] {text}")
        except Exception:
            pass
        finally:
            try:
                stream.close()
            except Exception:
                pass

    t = threading.Thread(target=_drain, name=f"{label}-stderr-drain", daemon=True)
    t.start()
    return t


def build_tcpdump_cmd(interface: str, snaplen: int, bpf: str, promisc: bool = False) -> list[str]:
    cmd = ["tcpdump", "-i", interface, "-U", "-n", "-s", str(snaplen), "-w", "-"]
    if not promisc:
        cmd.append("--no-promiscuous-mode")
    if bpf:
        cmd.append(bpf)
    return cmd


def main() -> int:
    parser = argparse.ArgumentParser(description="SDN Sentinel A1.3.1 Mirror DPI Agent")
    parser.add_argument("--interface", default="mirror0", help="Capture interface (default: mirror0)")
    parser.add_argument("--db-path", default=os.path.join(_ROOT_DIR, "runtime", "dpi", "packet_forensics.db"), help="SQLite forensics DB path")
    parser.add_argument("--bpf", default="not port 8181 and not port 5000 and not port 5173", help="BPF filter to avoid control/UI feedback")
    parser.add_argument("--snaplen", type=int, default=1600, help="Snapshot length in bytes")
    parser.add_argument("--queue-size", type=int, default=4096, help="Bounded packet queue capacity")
    parser.add_argument("--max-events", type=int, default=20000, help="Max retained DPI events in SQLite")
    parser.add_argument("--promisc", action="store_true", help="Enable promiscuous mode (normally NOT needed on mirror0)")
    parser.add_argument("--no-promisc", action="store_true", help="Explicitly disable promiscuous mode (default; CAP_NET_RAW only)")
    args = parser.parse_args()

    use_promisc = bool(args.promisc and not args.no_promisc)
    store = DpiEventStore(args.db_path, max_events=args.max_events, read_only=False)
    pipeline = DpiPipeline(
        store=store,
        queue_capacity=args.queue_size,
        capture_interface=args.interface,
    )
    pipeline.start()

    stop_flag = {"stop": False}

    def _handle_sig(_signum, _frame):
        stop_flag["stop"] = True

    signal.signal(signal.SIGTERM, _handle_sig)
    signal.signal(signal.SIGINT, _handle_sig)

    cmd = build_tcpdump_cmd(args.interface, args.snaplen, args.bpf, promisc=use_promisc)
    logger.info(f"Starting DPI capture: iface={args.interface} promisc={use_promisc} db={args.db_path} bpf='{args.bpf}'")
    proc = None
    last_log_mono = time.monotonic()

    try:
        while not stop_flag["stop"]:
            if not os.path.exists(f"/sys/class/net/{args.interface}"):
                logger.warning(f"Capture interface {args.interface} missing; retrying in 2s...")
                time.sleep(2.0)
                continue

            drain_thread = None
            proc = subprocess.Popen(
                cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                bufsize=0,
            )
            drain_thread = start_stderr_drain(proc.stderr, label="tcpdump")
            try:
                pcap = dpkt.pcap.Reader(proc.stdout)
                for ts, buf in pcap:
                    if stop_flag["stop"]:
                        break
                    pipeline.enqueue(buf, timestamp=float(ts))
                    mono_now = time.monotonic()
                    if mono_now - last_log_mono >= 10.0:
                        st = pipeline.engine.get_stats(
                            queue_depth=pipeline.packet_queue.qsize(),
                            queue_capacity=pipeline.queue_capacity,
                        )
                        logger.info(
                            f"DPI stats: rx={st['packets_received']} ok={st['packets_processed']} "
                            f"drop={st['packets_dropped']} err={st['parse_errors']} "
                            f"sessions={st['active_sessions']} expired={st['expired_sessions']} "
                            f"threats={st['threats_detected']} avg_us={st['avg_parse_latency_us']} "
                            f"flush_fail={pipeline.flush_failures} flush_retry={pipeline.flush_retries} "
                            f"drop_retry={pipeline.dropped_after_retries}"
                        )
                        last_log_mono = mono_now
            except Exception as exc:
                if not stop_flag["stop"]:
                    logger.warning(f"Capture stream interrupted ({exc}); restarting in 1s...")
            finally:
                if proc is not None and proc.poll() is None:
                    proc.terminate()
                    try:
                        proc.wait(timeout=2)
                    except subprocess.TimeoutExpired:
                        proc.kill()
                if drain_thread is not None:
                    drain_thread.join(timeout=1.0)
            if not stop_flag["stop"]:
                time.sleep(1.0)
    finally:
        clean_stop = pipeline.stop(timeout=6.5)
        if clean_stop:
            logger.info("DPI agent stopped cleanly.")
        else:
            logger.warning("DPI agent shutdown returned before worker thread exited.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
