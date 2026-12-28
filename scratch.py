def java_string_hashcode(s: str) -> int:
    h = 0
    for c in s:
        h = (31 * h + ord(c)) & 0xFFFFFFFF
    if h >= 0x80000000:
        h -= 0x100000000
    return h

def compute_app_cookie(mac: str) -> int:
    SENTINEL_COOKIE_NAMESPACE = 0x4700000000000000
    if not mac:
        return SENTINEL_COOKIE_NAMESPACE
    h = java_string_hashcode(mac.upper().strip())
    # apply mask & 0x0000FFFFFFFFFFFFL in java
    # h is python int which can be negative, so in java:
    # long hash = ((long)h) & 0x0000FFFFFFFFFFFFL;
    # In python:
    hash_val = h & 0x0000FFFFFFFFFFFF
    return SENTINEL_COOKIE_NAMESPACE | hash_val

print(hex(compute_app_cookie("00:00:00:00:00:01")))
