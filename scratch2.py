def generate_canonical_selector(criteria):
    parts = []
    for c in criteria:
        if c['type'] == 'ETH_SRC':
            parts.append(f"ETH_SRC:{c['mac']}")
        elif c['type'] == 'ETH_TYPE':
            parts.append(f"ETH_TYPE:{c['ethType']}")
        elif c['type'] == 'IP_PROTO':
            parts.append(f"IP_PROTO:{c['protocol']}")
        elif c['type'] == 'UDP_SRC':
            parts.append(f"UDP_SRC:{c['udpPort']}")
        elif c['type'] == 'UDP_DST':
            parts.append(f"UDP_DST:{c['udpPort']}")
    return ",".join(sorted(parts))

def generate_canonical_treatment(instructions):
    parts = []
    for inst in instructions:
        if inst['type'] == 'OUTPUT':
            parts.append(f"OUTPUT:{inst['port']}")
        elif inst['type'] == 'METER':
            parts.append(f"METER:{inst['meterId']}")
        elif inst['type'] == 'NOACTION':
            parts.append("DROP")
    if not parts:
        parts.append("DROP")
    return ",".join(sorted(parts))

print(generate_canonical_selector([{'type': 'ETH_TYPE', 'ethType': '0x806'}, {'type': 'ETH_SRC', 'mac': 'AA:BB'}]))
print(generate_canonical_treatment([]))
