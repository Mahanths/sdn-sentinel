# Least-Privilege DPI Capture & Cross-Account SQLite WAL Design (A1.3.1)

## 1. Minimum Required Capture Capability (`CAP_NET_RAW` only)

| Operation | Capability Required | Needed by `dpi_agent.py`? |
|---|---|---|
| Open `AF_PACKET` `SOCK_RAW` socket on `mirror0` with `--no-promiscuous-mode` | `CAP_NET_RAW` | **Yes** |
| Toggle interface promiscuous flag (`IFF_PROMISC`) | `CAP_NET_ADMIN` | **No** (set once on `mirror0` by OVS/bridge setup if needed) |
| Modify routes, links, OVS flows, iptables | `CAP_NET_ADMIN` | **No** (forbidden for DPI agent) |

Therefore, `sentinel-dpi.service` sets:
```ini
User=sentinel-dpi
Group=sentinel-dpi
CapabilityBoundingSet=CAP_NET_RAW
AmbientCapabilities=CAP_NET_RAW
NoNewPrivileges=true
```
**Do not** run the entire Python interpreter as `root`, and **do not** grant `CAP_NET_ADMIN` unless a specific NIC driver rejects non-promiscuous capture on a mirror port (in which case prefer setting `ip link set mirror0 promisc on` once during OVS setup).

## 2. Cross-Account SQLite WAL Permissions

When `sentinel-dpi` writes `/var/lib/sentinel-dpi/packet_forensics.db` and `api_server.py` reads it via `DpiEventStore(..., read_only=True)` (`file:...?mode=ro`):

1. **Create dedicated service account and directory:**
   ```bash
   sudo useradd --system --no-create-home --shell /usr/sbin/nologin sentinel-dpi
   sudo install -d -o sentinel-dpi -g sentinel-dpi -m 2750 /var/lib/sentinel-dpi
   # Add the API server's runtime user to group `sentinel-dpi` (read access only to DB/WAL)
   sudo usermod -aG sentinel-dpi <api-user>
   ```
2. **Important SQLite WAL `-shm` caveat:**
   - Normal SQLite WAL readers (`mode=ro`) require read+write access to the `-shm` shared-memory index file *or* an existing `-shm` file maintained by the active writer (`sentinel-dpi`).
   - With `UMask=0027`, `sentinel-dpi` creates `.db`, `.db-wal`, and `.db-shm` as `0640` (`rw-r-----`).
   - If the API user needs to open the DB strictly read-only while `sentinel-dpi` is temporarily stopped (no live `-shm` mapped), either:
     - Grant group read+write strictly to `packet_forensics.db-shm` (keeping `packet_forensics.db` `0640` read-only!), **or**
     - Use SQLite `immutable=1` only on static snapshots (never on a live-updating WAL database!).
3. **Checkpoint safety:**
   - `DpiEventStore(read_only=True)` never executes `PRAGMA journal_mode=WAL`, `CREATE TABLE`, `ALTER TABLE`, `INSERT`, or `DELETE`, so it cannot corrupt or take write ownership of the DB.
   - `sentinel-dpi` performs periodic `PRAGMA wal_checkpoint(PASSIVE)` (non-blocking) so WAL growth remains bounded even with concurrent readers.

## 3. Alternative Option (Restricted `tcpdump` Helper)
If systemd ambient capabilities are unavailable, remove `CAP_NET_RAW` from Python entirely and grant `setcap cap_net_raw=ep /usr/bin/tcpdump` restricted to a dedicated `sentinel-pcap` group (`chmod 750 /usr/bin/tcpdump && chgrp sentinel-pcap /usr/bin/tcpdump`).

