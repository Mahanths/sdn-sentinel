#!/usr/bin/env python3
"""
verify_openflow_handshake.py
Tests whether the OpenFlow TCP session can be established with ONOS
by attempting a raw TCP connection to 127.0.0.1:6653 and optionally
sending an OpenFlow Hello message to identify where the handshake stops.
"""
import socket
import struct
import time

ONOS_HOST = "127.0.0.1"
ONOS_PORT = 6653

# OpenFlow 1.3 Hello message (type=0, length=8, xid=1)
OF13_HELLO = struct.pack("!BBHI", 4, 0, 8, 1)

def main():
    print("================================================================================")
    print("  verify_openflow_handshake.py — OpenFlow TCP Handshake Test")
    print("================================================================================\n")

    # Step 1: TCP connect
    print(f"[1] TCP Connection to {ONOS_HOST}:{ONOS_PORT}")
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(3)
        s.connect((ONOS_HOST, ONOS_PORT))
        print(f"  ✅ TCP connection established to {ONOS_HOST}:{ONOS_PORT}")
    except ConnectionRefusedError:
        print(f"  ❌ Connection REFUSED — ONOS is not listening on {ONOS_HOST}:{ONOS_PORT}")
        print("     This is the root cause of ensure_connected() failure.")
        return
    except socket.timeout:
        print(f"  ❌ Connection TIMED OUT — port is filtered or host is unreachable")
        return
    except Exception as e:
        print(f"  ❌ Connection failed: {e}")
        return

    # Step 2: Send OpenFlow 1.3 Hello
    print(f"\n[2] Sending OpenFlow 1.3 Hello message...")
    try:
        s.sendall(OF13_HELLO)
        print(f"  ✅ Sent OF1.3 HELLO (version=0x04, type=0, length=8, xid=1)")
    except Exception as e:
        print(f"  ❌ Failed to send HELLO: {e}")
        s.close()
        return

    # Step 3: Wait for response
    print(f"\n[3] Waiting for ONOS HELLO response (3s timeout)...")
    try:
        s.settimeout(3)
        data = s.recv(256)
        if data:
            version = data[0]
            msg_type = data[1]
            length = struct.unpack("!H", data[2:4])[0]
            xid = struct.unpack("!I", data[4:8])[0]
            
            type_names = {0: "HELLO", 1: "ERROR", 5: "FEATURES_REQUEST", 6: "FEATURES_REPLY"}
            type_name = type_names.get(msg_type, f"UNKNOWN({msg_type})")
            
            print(f"  ✅ Received response from ONOS:")
            print(f"     OF Version : 0x{version:02x} ({'OF1.3' if version == 4 else 'OF1.0' if version == 1 else 'OTHER'})")
            print(f"     Message    : {type_name} (type={msg_type})")
            print(f"     Length     : {length}")
            print(f"     XID        : {xid}")
            
            if version == 4 and msg_type == 0:
                print(f"\n  ✅ HANDSHAKE STAGE: HELLO exchanged successfully.")
                print(f"     The OpenFlow session is negotiating. OVS should connect normally.")
            elif msg_type == 1:
                print(f"\n  ❌ HANDSHAKE STAGE: ONOS returned an ERROR response.")
                print(f"     The OpenFlow Hello was rejected. Check version compatibility.")
            else:
                print(f"\n  ⚠️ Unexpected message type {msg_type}. Handshake may differ.")
        else:
            print(f"  ❌ ONOS closed the connection without sending a response.")
            print("     Possible version negotiation failure (OVS OpenFlow13 vs ONOS expected).")
    except socket.timeout:
        print(f"  ❌ No response from ONOS within 3 seconds after HELLO.")
        print(f"     ONOS accepted the TCP connection but did not respond.")
        print(f"     Check ONOS OpenFlow provider status via REST.")
    except Exception as e:
        print(f"  ❌ Error receiving response: {e}")
    finally:
        s.close()

    print()
    print("[4] Summary:")
    print("  If the TCP connection failed  → ONOS port 6653 is not bound (docker mapping issue).")
    print("  If HELLO succeeded            → OVS handshake should work; check is_connected timing.")
    print("  If HELLO was rejected         → Version mismatch between OVS and ONOS.")

if __name__ == "__main__":
    main()
