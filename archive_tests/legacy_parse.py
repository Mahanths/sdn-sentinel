def parse_flow_id(flow_id_raw):
    # flow_id_raw is like: "10.10.10.103-192.178.211.188:5228-6"
    # or IPv6? We need to be careful.
    src_ip = None
    dst_ip = "N/A"
    dst_port = "N/A"
    protocol_num = "N/A"

    if flow_id_raw:
        # Typical format: src-dst:port-proto
        # Let's split by '-' from the right? No, IP can have '-'? No, IP has '.' or ':'
        # Better: find the last '-', that's protocol.
        parts = flow_id_raw.rsplit("-", 1)
        if len(parts) == 2:
            protocol_num = parts[1]
            rest = parts[0]
            # rest is src-dst:port
            if "-" in rest:
                src, dst_with_port = rest.split("-", 1)
                src_ip = src
                if ":" in dst_with_port and not dst_with_port.startswith("["): 
                    # basic IPv4 check. If IPv6 it's more complex.
                    dst_ip, dst_port = dst_with_port.rsplit(":", 1)
                else:
                    dst_ip = dst_with_port
            else:
                pass
    return src_ip, dst_ip, dst_port, protocol_num

print(parse_flow_id("10.10.10.103-192.178.211.188:5228-6"))
