# EXP-4A-005 Verdict

**Verdict:** FAIL

Host registration was validated using ONOS REST host injection to exercise the HostContextManager registration pipeline. This experiment validates controller-side registration consistency, not dataplane learning behavior.

| Metric | Run1 | Run2 | Run3 | Run4 | Run5 |
| --- | --- | --- | --- | --- | --- |
| ONOS Hosts | ✓ | ✓ | ✓ | ✓ | ✓ |
| Sentinel Hosts | ❌ | ❌ | ❌ | ❌ | ❌ |
| Duplicate MAC | 1 | 1 | 1 | 1 | 1 |
| Orphan Hosts | 44 | 44 | 44 | 44 | 44 |
| Policy Assigned | ✓ | ✓ | ✓ | ✓ | ✓ |
| Runtime Drift | 0 | 0 | 0 | 0 | 0 |
