import scapy.all as scapy
import random

def generate():
    pkts = []
    # Normal flow
    for i in range(10):
        p = scapy.Ether(src="00:11:22:33:44:55", dst="00:11:22:33:44:66")/scapy.IP(src="10.0.0.1", dst="10.0.0.2")/scapy.TCP(sport=1234, dport=80, flags="S" if i == 0 else "A")
        pkts.append(p)
    scapy.wrpcap("normal.pcap", pkts)
    
    pkts = []
    for i in range(100):
        sport = random.randint(1024, 65535)
        p = scapy.Ether(src="00:11:22:33:44:55", dst="00:11:22:33:44:66")/scapy.IP(src="10.0.0.1", dst="10.0.0.2")/scapy.TCP(sport=sport, dport=80, flags="S")
        pkts.append(p)
    scapy.wrpcap("synflood.pcap", pkts)

if __name__ == "__main__":
    generate()
