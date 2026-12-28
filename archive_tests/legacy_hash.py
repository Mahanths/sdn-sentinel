def java_string_hashcode(s):
    h = 0
    for c in s:
        h = (31 * h + ord(c)) & 0xFFFFFFFF
    return ((h + 0x80000000) & 0xFFFFFFFF) - 0x80000000

def java_objects_hash(*args):
    result = 1
    for a in args:
        element_hash = 0 if a is None else java_string_hashcode(a)
        result = (31 * result + element_hash) & 0xFFFFFFFF
    return hex(result)[2:]

cmd_id = "CMD-20-9-810b8629-8e19-422a-b710-acad610f9d4f"
idemp_key = "IDEMP-" + cmd_id
operator = "perf-700"
reason = "Manual REST request"

print(java_objects_hash(cmd_id, idemp_key, operator, reason))
