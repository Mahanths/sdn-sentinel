# Phase 2 BUG-004 Evidence Manifest

**Timestamp:** `20260702_170928`  
**Target Device:** `50:d4:f7:72:be:cd` (`10.10.10.254`)  
**Operation:** Manual Block Enforcement Verification  

---

## Required Artifacts Checklist

Please place or capture the following files in this evidence folder (`evidence/phase2_20260702_170928/`) after running the manual Block test:

- [ ] `backend.log` (containing `ENFORCE-TRACE-*` and `VERIFY-TRACE-*`)
- [ ] `ovs_dump_flows.out` (`sudo ovs-ofctl dump-flows s1 -O OpenFlow13`)
- [ ] `onos_flows.json` (ONOS flow table dump)
- [ ] `hosts.json` (`GET /hosts` output)
- [ ] `snapshot.json` (`GET /sdn/snapshot` output)
- [ ] `enforcement_journal.json` (copy of policy journal)
- [ ] `sqlite_state.txt` (host state in database)
