# SDN Sentinel V3 — Live Integration & Acceptance Framework (`tests/live_integration/`)

Standalone, fail-closed integration framework supporting both **single-node ONOS + OVS/Mininet** and **three-node ONOS/Atomix + OVS/Mininet** topologies.

## Critical Safety Rules

1. **Separated from Unit Tests:** Modules are intentionally NOT named `test_*.py` so `./tests/run_unit_tests.sh` (`tests/conftest.py`) never executes live deployment checks accidentally.
2. **Fail-Closed Authorization Gates:** Every mode other than read-only `--mode preflight --read-only` refuses to execute unless both `--authorize-gate <3|4|5>` and `--owner-ack <non-empty-approval-string>` are passed explicitly.
3. **Disposable State Only:** Never targets production `/home/mahanth-s/sdnproject/sdnsentinel.db`, `sdnsentinel_pre_rebuild_backup.db`, `logs/audit.log`, protected `core_5`, `tests_10`, `14/17` Phase 1C-R2 files, `126` ML artifacts, or frozen workspaces. Any run checks immutable SHA-256 hashes before and after execution.
4. **No Silent Deployment & No Auto `FI-27`:** Scripts never silently build `.oar` packages, restart ONOS/Karaf, mutate OVS/Mininet/iptables, or invoke `FI-27`. `FI-27` requires separate Gate 5 authorization (`--authorize-gate 5 --explicit-fi27-token ...`).

## Commands

```bash
# Read-only preflight (safe under Gate 1 / Gate 2)
./venv/bin/python3 -m tests.live_integration.runner --mode preflight --read-only

# Authorized Gate 3 single-node modules / full acceptance
./venv/bin/python3 -m tests.live_integration.runner --mode single-node-acceptance --authorize-gate 3 --owner-ack "OWNER-GATE3"

# Authorized Gate 4 three-node acceptance (requires passing single-node results.json)
./venv/bin/python3 -m tests.live_integration.runner --mode three-node-acceptance --authorize-gate 4 --owner-ack "OWNER-GATE4" --single-node-receipt evidence/live_acceptance/<run>/results.json
```

