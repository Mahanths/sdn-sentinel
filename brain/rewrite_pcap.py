import dpkt
import sys

def rewrite(infile, outfile):
    with open(infile, 'rb') as f_in, open(outfile, 'wb') as f_out:
        pcap_in = dpkt.pcap.Reader(f_in)
        pcap_out = dpkt.pcap.Writer(f_out)
        
        for ts, buf in pcap_in:
            eth = dpkt.ethernet.Ethernet(buf)
            # Unicast MAC addresses
            eth.src = b'\x66\x77\x88\x99\xaa\xbb'
            eth.dst = b'\x00\x11\x22\x33\x44\x55'
            pcap_out.writepkt(eth, ts)

if __name__ == "__main__":
    rewrite(sys.argv[1], sys.argv[2])
