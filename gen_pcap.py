from scapy.all import Ether, IP, TCP, wrpcap
import random

# Generate Normal Traffic (10 packets, same flow)
normal = []
for i in range(10):
    pkt = Ether()/IP(src="10.0.0.1", dst="10.0.0.2")/TCP(sport=1234, dport=80, flags="S" if i==0 else "A")
    normal.append(pkt)
wrpcap("normal.pcap", normal)

# Generate SYN flood (10,000 packets, random sources)
flood = []
for i in range(10000):
    src_ip = f"{random.randint(1,254)}.{random.randint(1,254)}.{random.randint(1,254)}.{random.randint(1,254)}"
    pkt = Ether()/IP(src=src_ip, dst="10.0.0.2")/TCP(sport=random.randint(1024, 65535), dport=80, flags="S")
    flood.append(pkt)
wrpcap("synflood.pcap", flood)
