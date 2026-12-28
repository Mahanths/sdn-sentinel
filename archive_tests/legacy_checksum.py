def java_string_hashcode(s: str) -> int:
    h = 0
    for c in s:
        h = (31 * h + ord(c)) & 0xFFFFFFFF
    return h if h < 0x80000000 else h - 0x100000000

def java_objects_hash(*args) -> int:
    result = 1
    for element in args:
        element_hash = 0 if element is None else java_string_hashcode(str(element))
        result = (31 * result + element_hash) & 0xFFFFFFFF
        result = result if result < 0x80000000 else result - 0x100000000
    return result

def compute_checksum(*args):
    h = java_objects_hash(*args)
    return hex(h & 0xFFFFFFFF)[2:]

print(compute_checksum("CMD-TEST", "IDEMP-TEST", "sentinel-backend", "test"))
