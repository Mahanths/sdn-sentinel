import subprocess
import dpkt
import time

proc = subprocess.Popen(
    ['tcpdump', '-i', 'enx00e04c3a1890', '-s', '65535', '-U', '-w', '-'],
    stdout=subprocess.PIPE, stderr=subprocess.DEVNULL
)
pcap = dpkt.pcap.Reader(proc.stdout)
for i, (ts, buf) in enumerate(pcap):
    print(f"pcap ts: {ts} (float: {float(ts)}), time.time(): {time.time()}")
    if i >= 2:
        break
proc.terminate()
