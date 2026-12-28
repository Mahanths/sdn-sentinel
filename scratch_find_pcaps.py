import os

def find_pcaps():
    dirs = ['/home/mahanth-s/CICIDS2018_ML', '/home/mahanth-s/sdnproject']
    pcaps = []
    for d in dirs:
        if not os.path.exists(d): continue
        for root, dirs, files in os.walk(d):
            for file in files:
                if file.endswith('.pcap') or file.endswith('.pcapng'):
                    pcaps.append(os.path.join(root, file))
    
    with open('/home/mahanth-s/sdnproject/found_pcaps.txt', 'w') as f:
        for p in pcaps:
            f.write(f"{p}\n")
    print(f"Found {len(pcaps)} PCAP files.")

if __name__ == "__main__":
    find_pcaps()
